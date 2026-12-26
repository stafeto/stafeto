// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The consumers of the switch over the ENA kind of device: the tables, the commands of the
//! stack, the rings of the consumers and the budgets of `switch.rs`, over the wire of
//! `enawire.rs` where the Virtio switch has its two queues. The rules are the Virtio switch's
//! for a device with no offload and no merged segments (what the consumers are told at ATTACH:
//! `offload` and `tso` false; with the queue of sending in the device (LLQ) `offload` is true, the
//! device sums the segment and reads the bodies of frames from the cells of the consumers, section
//! "The frames the device reads from the cells" of `docs/ena.md`): the consumers complete their own sums, a received TCP segment
//! the device checked goes to its consumer flagged `DONE_SUM_OK` (the device's receive offload
//! is the device's own, no ATTACH word), a frame of the segmentation offload is refused, a
//! frame of the wire is routed by `switchlogic::route` and copied into the ring of its consumer
//! or passed to the stack's lane.
//!
//! The step here replaces `Wire::step` when the service has consumers; everything it decides
//! runs on the host over the model of the device (the tests below). One instance of the
//! stack: the lane is the one of `route::DEFAULT_INSTANCE`.
//!
//! Buffers. A buffer of sending is in one place at a time, as in `switch.rs`: the pool (the
//! wire's), lent to the stack (`tx_supply`), the stack's frame in `tx_sub`, the device's
//! (queued, on its owner's account), or the stack's again when the switch turns a frame of
//! a consumer into the tables (`rx_ready`, back through `rx_back`). The account is
//! `inflight`: a consumer's number below `MAX_CONSUMERS`, the stack's at it.

use crate::books::{self, Woken};
use crate::enawire::{Rings, Rx, Wire};
use crate::frames::HDR_LEN;
use crate::ring::{
    BATCH_QUIET, BIG_WEIGHT, JUMBO_STACK_SHARE, PARK_GIVE, Period, RX_AHEAD, STACK_SHARE,
    SWEEP_IDLE_NS, SWEEP_PIECE, SWITCH_BASE, SWITCH_CTX, SWITCH_ROUTED, SWITCH_SOFT, SWITCH_TX,
    TX_BUFFERS, charge,
};
use crate::spsc::{pack_frame, unpack_frame};
use crate::stats::Stats;
use crate::switchlogic::commands::{self, Commands};
use crate::switchlogic::ring::{Tx, ZcFrame};
use crate::switchlogic::route::{self, Decision, Delivery, Reason, Source, Verdict};
use crate::switchlogic::sums;
use crate::switchlogic::tables::{MAX_CONSUMERS, Tables};
use core::sync::atomic::Ordering::Relaxed;
use ena::Platform;
use ena::io::PIECE_LEN;
use proto_net::switch::{BIG_FRAME_MAX, SWITCH_ASLEEP, SWITCH_POLLING};
use virtio_net::frames::MAX_FRAME;

/// The account of the stack's own frames in the queue of sending.
const STACK: usize = MAX_CONSUMERS;

// The flight of a ring at the device is no limit of its own: the share of buffers (`consumer_cap`)
// is, and the switch knows it (`books::blocked`).
const _: () = assert!(
    crate::switchlogic::ring::ZC_FLY >= crate::ring::TX_BUFFERS - crate::ring::JUMBO_STACK_SHARE
        || cfg!(feature = "break-zc-fly-small")
);

/// The terms of the reason a pass says another follows at once (`Out::more`), each true when it
/// holds, whatever the others say: the image of the measurement counts them to find what keeps a
/// run of passes going (`Counter::MoreRx` and the ones after it).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct More {
    /// Frames of the wire wait and the lane has room for them.
    pub rx: bool,
    /// Frames of the consumers are left in their rings that the pass could not take (its budget
    /// went, and they may still be taken).
    pub consumers: bool,
    /// SYNs that waited for a member went on (a full share) or the rings of the stack are not
    /// empty (frames to send, buffers back) or a command waits.
    pub rings: bool,
    /// A consumer has a frame its last look found (`go_idle`).
    pub idle: bool,
    /// The doorbells of the wire show work and none of the terms above does.
    pub bells: bool,
}

impl More {
    /// Another pass follows.
    pub const fn any(&self) -> bool {
        self.rx || self.consumers || self.rings || self.idle || self.bells
    }
}

/// What the caller of `Routed::step` does after it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Out {
    /// Frames were put in the ring of the stack: wake it.
    pub passed: bool,
    /// Buffers of sending were lent to a stack that was out of them: wake it.
    pub lent: bool,
    /// Another step follows at once.
    pub more: bool,
    /// The terms that made it so (`more` is their OR).
    pub why: More,
    /// The queue is out of step: the admin side must reset the device.
    pub broken: bool,
    /// The switch put answers in `Commands::to_stack` that the stack has not looked at.
    pub back: bool,
    /// The switch polls: the caller keeps the interrupt of the pair closed (it is not acknowledged
    /// and not unmasked) and the next pass comes from its timer (`BATCH_PERIOD_NS`), from a
    /// consumer that is about to sleep and from the stack.
    pub poll: bool,
    /// A timer is wanted after this many nanoseconds (the sweep of the flows, entries that
    /// wait for a buffer or for the next period).
    pub timer: Option<u64>,
}

pub struct Routed {
    #[cfg(feature = "timeline-tail")]
    pub packet: fn(&[u8], usize, bool),
    pub tables: Tables<'static>,
    /// The frame of a consumer, copied out of its ring and checked here.
    scratch: [u8; BIG_FRAME_MAX],
    /// The entries the rings themselves refused (`Tx::Refused`), apart from `tables.refused`.
    ring_refused: u64,
    pub queue_padding: bool,
    pub pair_bells: bool,
    /// The buffers of the queue of sending on each account.
    inflight: [u16; MAX_CONSUMERS + 1],
    /// The epoch of the wire the accounts were last made for: a new one returned every buffer
    /// the old pair held (`Wire::sync`), so the accounts start from nothing.
    epoch: u32,
    period: Period,
    /// The consumer whose frames come first in the next step.
    next_c: u8,
    /// Frames of consumers wait for a buffer or a share (see `consumer_frames`), and a
    /// consumer spent its entries of the period.
    blocked: bool,
    budget_hit: bool,
    last_sweep: u64,
    settle_until: u32,
    consumers_before: usize,
    woken: Woken,
    /// The `switch_idle` flags are set in the rings.
    idle_set: bool,
    /// The switch polls (`Out::poll`), and the passes in a row that moved no frame.
    polling: bool,
    quiet: u8,
    /// The buffers of sending the stack of the service may hold (`STACK_SHARE`; fewer with large
    /// frames, `set_jumbo`, so that the consumers have buffers for chains).
    stack_share: usize,
    /// The thread's clock in ticks (the soft share of a step is in them) and in nanoseconds
    /// (the period of the consumers), and the ticks at the start of the step.
    ticks: fn() -> u64,
    nanos: fn() -> u64,
    step_began: u64,
    passed: bool,
    /// The bytes of frames of consumers the switch copied out of their cells (the headers of a
    /// frame the device reads where it lies, the whole of any other): the bound of a step is
    /// stated for them in `docs/levels.md`.
    pub tx_copied: u64,
    /// The device sums the segments of TCP of the consumers (`txsum 1`): an entry with `TX_SUM`
    /// is taken. ATTACH says `offload` to the consumers by the same word.
    offload: bool,
}

/// The consumers of `t` that are attached now.
fn attached(t: &Tables<'_>) -> usize {
    t.consumers.iter().flatten().count()
}

impl Routed {
    /// The device sums the segments of the consumers (the queue is in the device and ATTACH says
    /// `offload`).
    pub fn set_offload(&mut self, on: bool) {
        self.offload = on;
    }

    /// The consumers' share of each period (`levels::consumer_share_ns`).
    pub fn set_share(&mut self, share: u64) {
        self.period = Period::with_share(share);
    }

    /// `ticks` and `nanos` are the clock of the step (the target gives the reads without the
    /// ISB, `rt::time::now_relaxed`: two reads may come out of order, so spans are taken with
    /// `saturating_sub`).
    pub fn new(tables: Tables<'static>, ticks: fn() -> u64, nanos: fn() -> u64) -> Routed {
        Routed {
            #[cfg(feature = "timeline-tail")]
            packet: |_, _, _| {},
            tables,
            scratch: [0; BIG_FRAME_MAX],
            ring_refused: 0,
            queue_padding: false,
            pair_bells: false,
            inflight: [0; MAX_CONSUMERS + 1],
            epoch: 0,
            period: Period::new(),
            next_c: 0,
            blocked: false,
            budget_hit: false,
            last_sweep: 0,
            settle_until: 0,
            consumers_before: 0,
            woken: Woken::new(),
            idle_set: false,
            polling: false,
            quiet: 0,
            stack_share: STACK_SHARE,
            ticks,
            nanos,
            step_began: 0,
            passed: false,
            tx_copied: 0,
            offload: false,
        }
    }

    /// The buffers of the queue of sending one consumer may have at a time.
    fn consumer_cap(&self) -> usize {
        ((TX_BUFFERS - self.stack_share) / attached(&self.tables).max(1)).max(4)
    }

    /// The service carries large frames: the stack of the service, whose frames are of 1 500
    /// bytes, holds fewer buffers of sending (`JUMBO_STACK_SHARE`) and the consumers have the
    /// rest, for the chains of up to five buffers a frame of theirs takes.
    pub fn set_jumbo(&mut self) {
        self.stack_share = JUMBO_STACK_SHARE;
    }

    /// The buffers of sending a frame of consumer `c` needs at most: one, or a whole chain when
    /// its interface carries large frames. The switch takes no frame from its ring before the
    /// pool has them, since a frame it took and could not queue would be lost (and TCP would
    /// wait for its timer to send it again).
    fn need(&self, c: usize) -> usize {
        match self.tables.consumers[c].as_ref() {
            Some(x) if x.ring.max_frame() > PIECE_LEN => ena::io::PIECES_MAX,
            _ => 1,
        }
    }

    fn over_soft(&self) -> bool {
        (self.ticks)().saturating_sub(self.step_began) > SWITCH_SOFT
    }

    /// The entries of the rings of the consumers the switch refused so far: by a rule of the
    /// tables (any reason) and by the ring itself (a shape it does not take).
    pub fn refused(&self) -> u64 {
        self.ring_refused
            + self
                .tables
                .refused
                .iter()
                .map(|&n| u64::from(n))
                .sum::<u64>()
    }

    /// Whether the switch polls now.
    pub fn polling(&self) -> bool {
        self.polling
    }

    /// The frames of the stack and of the consumers come in the lane's rings, the sent buffers
    /// come back, the frames of the wire go to the stack or to a consumer, and the doorbells
    /// ring. `now` is in nanoseconds; `wake` is told the raw handle of each consumer that
    /// sleeps and has news. `may_poll`: an interrupt of the pair came and is not acknowledged,
    /// so that a pass that finds a consumer running may start to poll (`Out::poll`).
    // The inputs of a pass are the wire, the lane, the clock, the queues of commands and
    // counters, the poll flag and the wake: each is another owner's.
    #[allow(clippy::too_many_arguments)]
    pub fn step<P: Platform + Clone>(
        &mut self,
        wire: &mut Wire<P>,
        lane: &Rings<'_>,
        now: u64,
        queue: &Commands,
        stats: &Stats,
        may_poll: bool,
        wake: &mut dyn FnMut(u64),
    ) -> Out {
        let mut out = Out::default();
        // While the switch polls the flags stay as they are: a consumer pokes at its sleep alone.
        if self.idle_set && !self.polling {
            self.clear_idle();
        }
        if wire.epoch() != self.epoch {
            self.epoch = wire.epoch();
            self.inflight = [0; MAX_CONSUMERS + 1];
            self.polling = false;
            // The frames of the old pair are lost with it, but the device holds them until it has
            // stopped: the entries of the cells they held are free once the new pair is there
            // (an even epoch, after the reset ended), and never when the device failed (init
            // unpins after it stopped the device).
            if wire.epoch().is_multiple_of(2) || cfg!(feature = "break-zc-reset-early") {
                for x in self.tables.consumers.iter_mut().flatten() {
                    x.ring.zc_reset();
                }
            }
        }
        let frames_before = {
            let c = wire.counts();
            c.rx.wrapping_add(c.tx)
        };
        self.step_began = (self.ticks)();
        self.passed = false;
        let more_park;
        {
            let t = &mut self.tables;
            t.now = (now / 1_000_000_000) as u32;
            t.now_ms = (now / 1_000_000) as u32;
            commands::drain(t, queue);
            commands::poll(t, queue);
            // SYNs that waited for a member: members that joined get them (at most
            // `PARK_GIVE` a step), the others expire.
            let given = route::unpark(t, PARK_GIVE);
            stats.rx_consumer.fetch_add(given as u32, Relaxed);
            stats.park_given.fetch_add(given as u32, Relaxed);
            more_park = given == PARK_GIVE;
        }
        // Sustained load that keeps every step over its soft share would keep the sweep off:
        // once it is overdue a piece goes in first.
        if crate::ring::sweep_piece_due(now.wrapping_sub(self.last_sweep)) {
            self.last_sweep = now;
            self.tables.sweep_piece(SWEEP_PIECE);
        }
        // What the stack gave back, then its frames to send.
        wire.take_back(lane);
        let mut taken = 0;
        let mut sub_budget = SWITCH_TX;
        while sub_budget > 0 {
            let Some(word) = lane.tx_sub.pop() else {
                break;
            };
            sub_budget -= 1;
            let (n, len, partial) = unpack_frame(word);
            let turned = self.stack_frame(wire, lane, stats, n, usize::from(len), partial);
            // A frame turned into the tables costs a copy and a route as a frame of a consumer
            // does: past the first few the step goes on only while it is short.
            taken += usize::from(turned);
            // The clock is read only past the base: below it the answer is "not over".
            if turned
                && !books::may_take(taken, SWITCH_BASE, taken >= SWITCH_BASE && self.over_soft())
            {
                sub_budget = 0;
            }
        }
        let inflight = &mut self.inflight;
        let consumers = &mut self.tables.consumers;
        out.broken |= wire.reclaim_zc(|owner, zc| {
            let slot = &mut inflight[usize::from(owner).min(STACK)];
            *slot = slot.saturating_sub(1);
            // The device is done with a frame of a consumer whose body it read where the cells
            // lie: the oldest of them (the device completes in order) frees its entries. The
            // completion of a copied frame of the same consumer frees none.
            if zc
                && let Some(Some(x)) = consumers.get_mut(usize::from(owner))
                && !cfg!(feature = "break-zc-complete-any")
            {
                x.ring.zc_complete();
            }
            if cfg!(feature = "break-zc-complete-any")
                && let Some(Some(x)) = consumers.get_mut(usize::from(owner))
            {
                x.ring.zc_complete();
            }
        });
        out.lent = wire.lend(
            lane,
            self.stack_share,
            lane.tx_sub.len() + usize::from(self.inflight[STACK]),
        );
        let more_c = self.consumer_frames(wire, lane, stats);
        // The frames of the wire.
        let mut room = RX_AHEAD.saturating_sub(lane.rx_ready.len());
        let budget = room.min(SWITCH_ROUTED);
        out.broken |= self.receive(wire, lane, stats, budget, &mut room);
        // The sweep goes only into a step that is inside its soft share.
        let since = now.wrapping_sub(self.last_sweep);
        if crate::ring::sweep_at_end(
            since,
            (self.ticks)().saturating_sub(self.step_began) > crate::ring::SWEEP_SOFT,
        ) {
            self.last_sweep = now;
            self.tables.sweep();
        }
        out.timer = self.after_tables(now, stats, wake);
        out.back = !queue.to_stack.is_empty();
        out.passed = self.passed;
        let more_rx = room > 0 && wire.rx_ready();
        let more_rings = more_park
            || !lane.tx_sub.is_empty()
            || !lane.rx_back.is_empty()
            || !lane.tx_back.is_empty()
            || !queue.to_switch.is_empty();
        let mut more = more_rx || more_c || more_rings;
        let mut idle = false;
        if !more {
            // Whether the next pass comes from a timer with the interrupt closed (a consumer
            // runs), decided before the flags go up (they say it to the consumers).
            let moved = {
                let c = wire.counts();
                c.rx.wrapping_add(c.tx) != frames_before
            };
            let awake = self.consumer_awake();
            (self.polling, self.quiet) = books::poll_next(
                self.polling,
                self.quiet,
                may_poll,
                awake,
                moved,
                BATCH_QUIET,
            );
            // The consumers' flags go up before the last look at their rings.
            idle = self.go_idle(wire, queue);
            more = idle;
        }
        out.poll = self.polling && !more;
        let bells = wire.bells(lane, self.pair_bells);
        out.why = More {
            rx: more_rx,
            consumers: more_c,
            rings: more_rings,
            idle,
            bells: bells && !more,
        };
        out.more = bells || more;
        out
    }

    /// Whether an attached consumer is not sleeping (its idle flag is down): it runs, or waits
    /// for something else, and it looks at its ring itself.
    fn consumer_awake(&self) -> bool {
        self.tables
            .consumers
            .iter()
            .flatten()
            .any(|x| !x.ring.consumer_idle())
    }

    /// The end of a run when the caller looked at the queue once more and found a frame: the
    /// consumers' flags come down.
    pub fn clear_idle(&mut self) {
        self.idle_set = false;
        for x in self.tables.consumers.iter().flatten() {
            x.ring.set_switch_idle(false);
        }
    }

    /// The last look before sleeping: every ring gets `switch_idle = 1`, a full barrier
    /// follows, and a frame a consumer wrote meanwhile (or a command) cancels the sleep.
    fn go_idle<P: Platform + Clone>(&mut self, wire: &Wire<P>, queue: &Commands) -> bool {
        let mut any = false;
        for x in self.tables.consumers.iter().flatten() {
            // A consumer that spent its budget does not poke the switch: its entries wait for
            // the timer of the next period.
            let left = self.period.left();
            x.ring.set_switch_state(match (left, self.polling) {
                (false, _) => 0,
                (true, true) => SWITCH_POLLING,
                (true, false) => SWITCH_ASLEEP,
            });
            any = true;
        }
        if !any {
            return false;
        }
        self.idle_set = true;
        // A consumer whose frame waits for a buffer or its share of the queue is no work (the
        // 1 ms timer and the returned buffers look at it again).
        let (cap, free) = (self.consumer_cap(), wire.tx_free());
        let work = books::has_work(
            self.tables
                .consumers
                .iter()
                .enumerate()
                .filter_map(|(c, x)| {
                    x.as_ref().map(|x| {
                        // A consumer that needs more buffers than the pool has is blocked: its
                        // share counts as spent.
                        let inflight = if free < self.need(c) {
                            cap
                        } else {
                            usize::from(self.inflight[c])
                        };
                        (x.ring.tx_pending() && self.period.left(), inflight)
                    })
                }),
            cap,
            free,
            !queue.to_switch.is_empty(),
        );
        if work {
            self.clear_idle();
        }
        work
    }

    /// A frame of the stack: a turn to the shared address goes through the tables, any other
    /// into the queue. Whether the frame was turned into the tables.
    fn stack_frame<P: Platform + Clone>(
        &mut self,
        wire: &mut Wire<P>,
        lane: &Rings<'_>,
        stats: &Stats,
        n: u16,
        len: usize,
        partial: bool,
    ) -> bool {
        let slice = wire.bytes(n);
        let frame = &slice[HDR_LEN..HDR_LEN + len];
        let t = &mut self.tables;
        if route::faces_own(t, frame) || route::faces_loop(frame) {
            let decision = if route::faces_loop(frame) {
                stats.looped.fetch_add(1, Relaxed);
                route::route_loop(t, frame)
            } else {
                stats.hairpin.fetch_add(1, Relaxed);
                route::route(t, frame, Source::Stack)
            };
            match decision {
                // A stale byte of the stack's: the frame goes back, and the stack answers it. A
                // full ring of frames for the stack drops it (TCP repeats it).
                Decision::Stack | Decision::Instance(_) => {
                    if books::offer(lane.rx_ready, pack_frame(n, len as u16, partial)) {
                        self.passed = true;
                    } else {
                        wire.tx_release(n);
                    }
                }
                Decision::Drop(why) => {
                    stats.drops[why as usize].fetch_add(1, Relaxed);
                    wire.tx_release(n);
                }
                d => {
                    if let Decision::Consumer { consumer, .. } = d {
                        stats.rx_consumer.fetch_add(1, Relaxed);
                        stats.rx_by[usize::from(consumer) % 8].fetch_add(1, Relaxed);
                    }
                    // The frame never reaches the device: a partial sum is good as it is.
                    route::deliver(t, sums::mark(d, partial), frame);
                    wire.tx_release(n);
                }
            }
            return true;
        }
        // The stack sums its own segments on a device with no offload (`partial` is never
        // set): the frame goes as it is. On a device that sums (the queue in the device) the
        // stack leaves the sum of the pseudo-header, and the device completes the segment.
        let sum = if partial && !cfg!(feature = "break-stack-sum-ignored") {
            sums::tx_sum_of(&wire.bytes(n)[HDR_LEN..HDR_LEN + len])
        } else {
            None
        };
        let queued = match sum {
            Some(sum) => wire.submit_sum(n, len as u16, STACK as u8, sum),
            None => wire.submit(n, len as u16, STACK as u8),
        };
        if queued {
            self.inflight[STACK] += 1;
        }
        false
    }

    /// Takes frames of the consumers' TX rings in turn, one from each in a round, up to
    /// `SWITCH_CTX`, and starts the next step with the next consumer. True when frames are
    /// left.
    fn consumer_frames<P: Platform + Clone>(
        &mut self,
        wire: &mut Wire<P>,
        lane: &Rings<'_>,
        stats: &Stats,
    ) -> bool {
        let cap = self.consumer_cap();
        // One clock read per entry: the end of an entry is the start of the next (the loop
        // between them is a few instructions, charged to the consumer that follows).
        let mut clock = (self.nanos)();
        self.period.refresh(clock);
        let mut budget = SWITCH_CTX;
        let mut taken = 0;
        let mut progressed = true;
        let mut blocked = false;
        let mut spent = false;
        let mut capped = false;
        while budget > 0 && progressed {
            progressed = false;
            for k in 0..MAX_CONSUMERS {
                if budget == 0 {
                    break;
                }
                // Frames past the first few go on only while the step is short.
                if !books::may_take(taken, SWITCH_BASE, taken >= SWITCH_BASE && self.over_soft()) {
                    budget = 0;
                    break;
                }
                let c = (usize::from(self.next_c) + k) % MAX_CONSUMERS;
                // A frame waits in its ring while this consumer holds its share of the queue,
                // or no buffer is free.
                if books::blocked(usize::from(self.inflight[c]), cap, wire.tx_free())
                    || wire.tx_free() < self.need(c)
                {
                    capped |= self.tables.consumers[c]
                        .as_ref()
                        .is_some_and(|x| x.ring.tx_waiting());
                    blocked = true;
                    continue;
                }
                // The consumer spent its entries of this period: the rest waits for the timer.
                if !self.period.left() {
                    blocked = true;
                    spent = true;
                    continue;
                }
                let Some(x) = self.tables.consumers[c].as_mut() else {
                    continue;
                };
                let began = clock;
                if x.ring.closing {
                    continue;
                }
                // A ring that has frames at the device is read by the zero-copy take whatever the
                // wire is now (the pair may be down): the copy take would read them again.
                let taken_tx = if (wire.llq_on() || x.ring.zc_in_flight() > 0) && x.ring.zc_ready()
                {
                    if self.queue_padding && x.ring.queue_pad() {
                        crate::profile::count(crate::profile::Counter::QueuedPad);
                    }
                    x.ring.take_tx_zc(&mut self.scratch)
                } else {
                    x.ring.take_tx(&mut self.scratch)
                };
                self.tx_copied += match taken_tx {
                    Tx::Frame(n) | Tx::Sum(n) | Tx::Loop(n) => n as u64,
                    Tx::Cells(f) => f.head as u64,
                    _ => 0,
                };
                match taken_tx {
                    Tx::Empty => {}
                    Tx::Refused => {
                        self.ring_refused += 1;
                        x.ring.refused = x.ring.refused.wrapping_add(1);
                        progressed = true;
                        budget -= 1;
                        taken += 1;
                    }
                    Tx::Frame(len) => {
                        progressed = true;
                        budget -= 1;
                        taken += 1;
                        if len > PIECE_LEN {
                            // A large frame is a heavy one (`BIG_WEIGHT`).
                            charge(&mut budget, &mut taken, BIG_WEIGHT - 1);
                        }
                        self.consumer_frame(wire, lane, stats, c as u8, len);
                    }
                    Tx::Sum(len) => {
                        progressed = true;
                        budget -= 1;
                        taken += 1;
                        if len > PIECE_LEN {
                            // A large frame is a heavy one (`BIG_WEIGHT`).
                            charge(&mut budget, &mut taken, BIG_WEIGHT - 1);
                        }
                        if wire.llq_on() && self.offload {
                            // The device sums the segment (the queue in the device).
                            self.consumer_frame_sum(wire, lane, stats, c as u8, len, None);
                        } else {
                            // ATTACH said the device has no offload: the entry is refused.
                            route::refuse_tx(&mut self.tables, c as u8, Reason::Sum);
                        }
                    }
                    Tx::Cells(f) => {
                        // A frame the device reads where it lies costs the switch its headers
                        // alone, a frame's weight whatever its length (decision llq, 4.3).
                        progressed = true;
                        budget -= 1;
                        taken += 1;
                        self.consumer_zc(wire, lane, stats, c as u8, f);
                    }
                    Tx::Loop(len) => {
                        progressed = true;
                        budget -= 1;
                        taken += 1;
                        self.consumer_loop(wire, lane, stats, c as u8, len);
                    }
                    Tx::Tso { .. } => {
                        // And that it does not cut.
                        progressed = true;
                        budget -= 1;
                        taken += 1;
                        route::refuse_tx(&mut self.tables, c as u8, Reason::Tso);
                        if let Some(x) = self.tables.consumers[c].as_mut() {
                            x.ring.tso_done();
                        }
                    }
                }
                clock = (self.nanos)();
                self.period.spend(clock.saturating_sub(began));
            }
        }
        self.budget_hit = spent;
        if spent {
            stats.budget_waits.fetch_add(1, Relaxed);
        }
        if capped {
            stats.cap_waits.fetch_add(1, Relaxed);
        }
        self.next_c = (self.next_c + 1) % MAX_CONSUMERS as u8;
        // Frames that wait for a buffer or a share of the queue do not make the switch run
        // again at once (it would spin above the stack): the timer looks again in a
        // millisecond, and the steps that return buffers go on as before.
        let waiting = self
            .tables
            .consumers
            .iter()
            .flatten()
            .any(|x| x.ring.tx_waiting());
        self.blocked = blocked && waiting;
        // More follows at once only for entries that may still be taken.
        budget == 0 && self.period.left() && waiting
    }

    /// The frame of consumer `c` (in `scratch`, `len` bytes): checked, then sent, or turned
    /// into the tables when it is for the shared address.
    fn consumer_frame<P: Platform + Clone>(
        &mut self,
        wire: &mut Wire<P>,
        lane: &Rings<'_>,
        stats: &Stats,
        c: u8,
        len: usize,
    ) {
        self.consumer_frame_with(wire, lane, stats, c, len, None);
    }

    /// `consumer_frame` for a frame whose verdict is known already (`pre`: the headers of a frame
    /// of the zero-copy path were checked, and the checks and their counters move once).
    fn consumer_frame_with<P: Platform + Clone>(
        &mut self,
        wire: &mut Wire<P>,
        lane: &Rings<'_>,
        stats: &Stats,
        c: u8,
        len: usize,
        pre: Option<Verdict>,
    ) {
        let t = &mut self.tables;
        let frame = &self.scratch[..len];
        let verdict = match pre {
            Some(v) => v,
            None => route::check_tx(t, c, frame),
        };
        match verdict {
            // `check_tx` never answers the last two (the entries flagged `TX_LOOP` go through
            // `check_tx_loop`).
            Verdict::Refuse(_) | Verdict::Loop | Verdict::Broke => {}
            Verdict::Send if len > PIECE_LEN => {
                // A frame of several buffers (large frames): one account unit for each.
                let took = wire.submit_big(frame, c);
                if took > 0 {
                    #[cfg(feature = "timeline-tail")]
                    (self.packet)(frame, len, false);
                    stats.tx_consumer.fetch_add(1, Relaxed);
                    self.inflight[usize::from(c)] += took as u16;
                }
            }
            Verdict::Send => {
                let Some(n) = wire.tx_alloc() else {
                    return;
                };
                wire.bytes(n)[HDR_LEN..HDR_LEN + len].copy_from_slice(frame);
                if wire.submit(n, len as u16, c) {
                    #[cfg(feature = "timeline-tail")]
                    (self.packet)(frame, len, false);
                    stats.tx_consumer.fetch_add(1, Relaxed);
                    self.inflight[usize::from(c)] += 1;
                }
            }
            Verdict::Hairpin => {
                stats.hairpin.fetch_add(1, Relaxed);
                let d = route::route(t, frame, Source::Consumer(c));
                match d {
                    Decision::Drop(why) => {
                        stats.drops[why as usize].fetch_add(1, Relaxed);
                    }
                    Decision::Stack | Decision::Instance(_) | Decision::ArpAll => {
                        route::deliver(t, d, frame);
                        // The stack gets a buffer of sending to read the frame in; it comes
                        // back through `rx_back`. The frame never reaches the device. The stack
                        // of the service runs at the MTU of 1 500: a longer frame goes nowhere.
                        if len > MAX_FRAME {
                            stats.lane_oversize.fetch_add(1, Relaxed);
                        } else if let Some(n) = wire.tx_alloc() {
                            wire.bytes(n)[HDR_LEN..HDR_LEN + len].copy_from_slice(frame);
                            if books::offer(lane.rx_ready, pack_frame(n, len as u16, false)) {
                                self.passed = true;
                            } else {
                                wire.tx_release(n);
                            }
                        }
                    }
                    d => {
                        route::deliver(t, sums::mark(d, false), frame);
                    }
                }
            }
        }
    }

    /// A frame of consumer `c` the device reads where the cells lie (`Tx::Cells`): the headers
    /// in `scratch` are checked and go in the line, the body goes by the addresses of the pages
    /// of the cells, and the entries are free once the device completes the frame. A frame the
    /// tables take, a refused one or one the device cannot take is finished or goes by the copy.
    fn consumer_zc<P: Platform + Clone>(
        &mut self,
        wire: &mut Wire<P>,
        lane: &Rings<'_>,
        stats: &Stats,
        c: u8,
        f: ZcFrame,
    ) {
        // ATTACH said the device does not sum: an entry with `TX_SUM` is refused here too.
        if f.sum && !self.offload {
            route::refuse_tx(&mut self.tables, c, Reason::Sum);
            if let Some(x) = self.tables.consumers[usize::from(c)].as_mut() {
                x.ring.zc_finish_last();
            }
            return;
        }
        // The frame ends where its IP packet does (a short frame may carry padding after it).
        let ip_end = usize::from(u16::from_be_bytes([self.scratch[16], self.scratch[17]])) + 14;
        let f =
            if ip_end >= f.head && ip_end <= f.len && !cfg!(feature = "break-sum-uses-frame-len") {
                ZcFrame { len: ip_end, ..f }
            } else {
                f
            };
        let verdict = route::check_tx_head(&mut self.tables, c, &self.scratch, f.head, f.len);
        let Some(x) = self.tables.consumers[usize::from(c)].as_mut() else {
            return;
        };
        match verdict {
            Verdict::Send => {
                // The headers the device gets are the checked copy, whatever the cells say now.
                if cfg!(feature = "break-zc-header-from-cell") {
                    x.ring.zc_read(&f, 0, &mut self.scratch[..f.head]);
                }
                let mut sum = ena::io::TxSum::default();
                if f.sum {
                    match sums::seed_head(&mut self.scratch[..f.head], f.len) {
                        Some(s) => sum = s,
                        None => {
                            route::refuse_tx(&mut self.tables, c, Reason::Proto);
                            if let Some(x) = self.tables.consumers[usize::from(c)].as_mut() {
                                x.ring.zc_finish_last();
                            }
                            return;
                        }
                    }
                }
                if cfg!(feature = "break-zc-copies-body") {
                    // The body is copied out of the cell as the old path did.
                    let len = f.len.min(self.scratch.len());
                    x.ring.zc_read(&f, f.head, &mut self.scratch[f.head..len]);
                    self.tx_copied += (len - f.head) as u64;
                }
                let mut body = [(0u64, 0u16); ena::io::BODY_MAX];
                let n = x.ring.zc_body(&f, &mut body);
                let queued = (n > 0 || f.len == f.head)
                    && wire.submit_push(&self.scratch[..f.head], &body[..n], sum, c);
                if queued {
                    #[cfg(feature = "timeline-tail")]
                    (self.packet)(&self.scratch[..f.head], f.len, false);
                    stats.tx_consumer.fetch_add(1, Relaxed);
                    self.inflight[usize::from(c)] += 1;
                    return;
                }
            }
            Verdict::Refuse(_) | Verdict::Loop | Verdict::Broke => {
                x.ring.zc_finish_last();
                return;
            }
            Verdict::Hairpin => {}
        }
        // The frame goes by the copy: a frame for the tables or one the device did not take.
        let len = f.len.min(self.scratch.len());
        x.ring.zc_read(&f, 0, &mut self.scratch[..len]);
        self.tx_copied += (len - f.head) as u64;
        x.ring.zc_finish_last();
        // The headers were checked once: the copy goes with their verdict.
        let pre = (!cfg!(feature = "break-zc-checks-twice")).then_some(verdict);
        if f.sum {
            self.consumer_frame_sum(wire, lane, stats, c, len, pre);
        } else {
            self.consumer_frame_with(wire, lane, stats, c, len, pre);
        }
    }

    /// The frame of consumer `c` in `scratch` with `TX_SUM`, on a device that sums the segment:
    /// checked, its pseudo-header sum written, and sent with the sums asked of the device (a
    /// frame for the tables keeps its partial sum, which the stack there completes).
    fn consumer_frame_sum<P: Platform + Clone>(
        &mut self,
        wire: &mut Wire<P>,
        lane: &Rings<'_>,
        stats: &Stats,
        c: u8,
        len: usize,
        pre: Option<Verdict>,
    ) {
        let t = &mut self.tables;
        let verdict = match pre {
            Some(v) => v,
            None => route::check_tx(t, c, &self.scratch[..len]),
        };
        if !matches!(verdict, Verdict::Send) {
            // A frame for the tables or a refused one goes the way of a frame with no sum.
            if matches!(verdict, Verdict::Hairpin) {
                self.consumer_frame_with(wire, lane, stats, c, len, Some(verdict));
            }
            return;
        }
        // The padding after the IP packet does not go out and is no part of the segment.
        let len = if cfg!(feature = "break-sum-uses-frame-len") {
            len
        } else {
            sums::wire_len(&self.scratch[..len])
        };
        let head = len.min(ena::io::PIECE_LEN);
        let Some(sum) = sums::seed_head(&mut self.scratch[..head.min(94)], len) else {
            route::refuse_tx(&mut self.tables, c, Reason::Proto);
            return;
        };
        if len > PIECE_LEN {
            // A large frame: one buffer for each piece, the device sums the whole segment.
            let took = wire.submit_big_with(&self.scratch[..len], c, sum);
            if took > 0 {
                #[cfg(feature = "timeline-tail")]
                (self.packet)(&self.scratch[..len], len, false);
                stats.tx_consumer.fetch_add(1, Relaxed);
                self.inflight[usize::from(c)] += took as u16;
            }
            return;
        }
        let Some(n) = wire.tx_alloc() else {
            return;
        };
        wire.bytes(n)[HDR_LEN..HDR_LEN + len].copy_from_slice(&self.scratch[..len]);
        if wire.submit_sum(n, len as u16, c, sum) {
            #[cfg(feature = "timeline-tail")]
            (self.packet)(&self.scratch[..len], len, false);
            stats.tx_consumer.fetch_add(1, Relaxed);
            self.inflight[usize::from(c)] += 1;
        }
    }

    /// A packet of the loopback network of consumer `c` (entry flagged `TX_LOOP`, copied into
    /// `scratch`): checked, then routed by its port to the stack of the service or to a consumer.
    fn consumer_loop<P: Platform + Clone>(
        &mut self,
        wire: &mut Wire<P>,
        lane: &Rings<'_>,
        stats: &Stats,
        c: u8,
        len: usize,
    ) {
        let t = &mut self.tables;
        let frame = &self.scratch[..len];
        if route::check_tx_loop(t, c, frame) != Verdict::Loop {
            return;
        }
        stats.looped.fetch_add(1, Relaxed);
        match route::route_loop(t, frame) {
            Decision::Drop(why) => {
                stats.drops[why as usize].fetch_add(1, Relaxed);
            }
            Decision::Stack | Decision::Instance(_) | Decision::ArpAll => {
                if let Some(n) = wire.tx_alloc() {
                    wire.bytes(n)[HDR_LEN..HDR_LEN + len].copy_from_slice(frame);
                    // No sums are on the loopback, and none is checked.
                    if books::offer(lane.rx_ready, pack_frame(n, len as u16, true)) {
                        self.passed = true;
                    } else {
                        wire.tx_release(n);
                    }
                }
            }
            d => {
                route::deliver(t, d, frame);
            }
        }
    }

    /// Takes up to `budget` frames off the queue of receiving, each to the stack (its buffer
    /// and the length of its frame), to a consumer (copied into its ring, the buffer back in
    /// the queue), or back to the queue when the tables drop it. `room` is what the lane can
    /// still take: a frame for the stack with no room is dropped and counted. True when the
    /// queue is out of step.
    fn receive<P: Platform + Clone>(
        &mut self,
        wire: &mut Wire<P>,
        lane: &Rings<'_>,
        stats: &Stats,
        mut budget: usize,
        room: &mut usize,
    ) -> bool {
        let mut taken = 0;
        while budget > 0 {
            if taken >= SWITCH_BASE && self.over_soft() {
                break;
            }
            taken += 1;
            let (n, len, sum_ok) = match wire.rx_take() {
                Rx::Empty => break,
                Rx::Broken => return true,
                Rx::Skipped => {
                    budget -= 1;
                    continue;
                }
                Rx::Big { len, sum_ok } => {
                    budget -= 1;
                    charge(&mut budget, &mut taken, BIG_WEIGHT - 1);
                    self.receive_big(wire, stats, len, sum_ok);
                    continue;
                }
                Rx::Frame { n, len, sum_ok } => (n, len, sum_ok),
            };
            budget -= 1;
            let slice = wire.bytes(n);
            let frame = &slice[HDR_LEN..HDR_LEN + len];
            match route::route(&mut self.tables, frame, Source::Wire) {
                Decision::Drop(why) => {
                    stats.drops[why as usize].fetch_add(1, Relaxed);
                    wire.dropped(n);
                }
                d => {
                    if let Decision::Consumer { consumer, .. } = d {
                        #[cfg(feature = "timeline-tail")]
                        (self.packet)(frame, len, true);
                        stats.rx_consumer.fetch_add(1, Relaxed);
                        stats.rx_by[usize::from(consumer) % 8].fetch_add(1, Relaxed);
                    }
                    // A segment the device checked goes to a consumer with its sum vouched for
                    // (`DONE_SUM_OK`), so the stack of the consumer does not sum it again.
                    let vouched =
                        sums::wire_sum_ok(sum_ok, frame) && !cfg!(feature = "break-drop-done-sum");
                    if vouched && matches!(d, Decision::Consumer { .. }) {
                        stats.sum_rx.fetch_add(1, Relaxed);
                    }
                    let delivery =
                        route::deliver_wire(&mut self.tables, sums::mark(d, vouched), frame);
                    if delivery == Delivery::Taken {
                        wire.consumed(n);
                    } else if delivery == Delivery::Lost {
                        wire.dropped(n);
                    } else if len > MAX_FRAME {
                        // The stack of the service runs at the MTU of 1 500.
                        stats.lane_oversize.fetch_add(1, Relaxed);
                        wire.dropped(n);
                    } else if *room == 0 {
                        stats.lane_full.fetch_add(1, Relaxed);
                        wire.dropped(n);
                    } else {
                        *room -= 1;
                        // The ring cannot be full: `room` counted its free places.
                        if lane.rx_ready.push(pack_frame(n, len as u16, false)) {
                            wire.passed();
                            self.passed = true;
                        } else {
                            wire.dropped(n);
                        }
                    }
                }
            }
        }
        false
    }

    /// A frame of the wire that came in several buffers (`len` bytes in `Wire::big`): routed as
    /// any other and copied into the cells of its consumer. The stack of the service takes none
    /// (its MTU is 1 500): a frame for it, or for every consumer and the stack (ARP), goes to the
    /// consumers alone and is counted as dropped.
    fn receive_big<P: Platform + Clone>(
        &mut self,
        wire: &mut Wire<P>,
        stats: &Stats,
        len: usize,
        sum_ok: bool,
    ) {
        let frame = wire.big(len);
        let passed = match route::route(&mut self.tables, frame, Source::Wire) {
            Decision::Drop(why) => {
                stats.drops[why as usize].fetch_add(1, Relaxed);
                false
            }
            d => {
                if let Decision::Consumer { consumer, .. } = d {
                    #[cfg(feature = "timeline-tail")]
                    (self.packet)(frame, len, true);
                    stats.rx_consumer.fetch_add(1, Relaxed);
                    stats.rx_by[usize::from(consumer) % 8].fetch_add(1, Relaxed);
                }
                let vouched = sums::wire_sum_ok(sum_ok, frame);
                if vouched && matches!(d, Decision::Consumer { .. }) {
                    stats.sum_rx.fetch_add(1, Relaxed);
                }
                let delivery = route::deliver_wire(&mut self.tables, sums::mark(d, vouched), frame);
                if delivery == Delivery::Stack {
                    stats.lane_oversize.fetch_add(1, Relaxed);
                }
                delivery == Delivery::Taken
            }
        };
        if passed {
            wire.big_passed();
        } else {
            wire.big_dropped();
        }
    }

    /// The end of a step: consumers with new frames are woken when they sleep, the counters and
    /// the indices are published, and the delay of the timer the sweep or the waiting entries
    /// want.
    fn after_tables(&mut self, now: u64, stats: &Stats, wake: &mut dyn FnMut(u64)) -> Option<u64> {
        let t = &mut self.tables;
        for (c, slot) in t.consumers.iter().enumerate() {
            let Some(x) = slot else { continue };
            x.ring.publish();
            let head = x.ring.done_head();
            // A new consumer on a number starts from nothing (`Woken` keys on the generation).
            if self.woken.news(c, x.generation, head) && x.wake != 0 && x.ring.consumer_idle() {
                wake(x.wake);
            }
        }
        let count = attached(t);
        if count < self.consumers_before {
            self.settle_until = t.flows.rounds().wrapping_add(3);
        }
        self.consumers_before = count;
        stats.consumers.store(count as u32, Relaxed);
        stats.flows.store(t.flows.len() as u32, Relaxed);
        stats
            .unconfirmed
            .store(t.flows.unconfirmed() as u32, Relaxed);
        stats.evicted.store(t.flows.evicted, Relaxed);
        stats.expired.store(t.flows.expired, Relaxed);
        stats.left.store(t.left, Relaxed);
        let (mut full, mut refused) = (0u32, 0u32);
        for x in t.consumers.iter().flatten() {
            full = full.wrapping_add(x.ring.rx_full);
            refused = refused.wrapping_add(x.ring.refused);
        }
        stats.rx_full.store(full, Relaxed);
        stats.tx_refused.store(refused, Relaxed);
        for (slot, v) in stats.refused_by.iter().zip(t.refused.iter()) {
            slot.store(*v, Relaxed);
        }
        // A consumer left lately: the rounds that return its number follow fast.
        let settling = t.flows.rounds().wrapping_sub(self.settle_until) >= u32::MAX / 2;
        let sweeping = count > 0 || !t.flows.is_empty() || settling || t.parked() > 0;
        if !(sweeping || self.blocked) {
            return None;
        }
        Some(if self.blocked && self.budget_hit {
            // The entries wait for the next period.
            self.period.remaining(now).max(20_000)
        } else if self.blocked {
            1_000_000
        } else if settling {
            2_000_000
        } else {
            SWEEP_IDLE_NS
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::Proto;
    use crate::spsc::Spsc;
    use crate::switchlogic::ring::tests::Rig as RingRig;
    use crate::switchlogic::tables::tests::{OWN, SECRET, tag};
    use crate::switchlogic::tables::{Flow, Flows};
    use crate::switchlogic::zc;
    use core::sync::atomic::AtomicBool;
    use ena::device::Event;
    use ena::io::{BUFFER_LEN, Buffers, IO_END};
    use ena::model::{Model, Scenario, region};
    use proto_net::switch::{self as sw, Layout};

    const MS: u64 = 1_000_000;
    const MSI: [Option<(u64, u32)>; 2] = [Some((0x0801_0040, 5)), Some((0x0801_0040, 6))];
    const PEER: ([u8; 6], [u8; 4]) = ([2, 0, 0, 0, 0, 9], [203, 0, 113, 9]);
    const ME: ([u8; 6], [u8; 4]) = (OWN.mac, OWN.ip);
    const BLOCK0: u16 = 49152;

    struct Lane {
        rx_ready: Spsc<256>,
        rx_back: Spsc<256>,
        tx_sub: Spsc<256>,
        tx_supply: Spsc<256>,
        tx_back: Spsc<256>,
        starved: AtomicBool,
    }

    impl Lane {
        fn rings(&self) -> Rings<'_> {
            Rings {
                rx_ready: &self.rx_ready,
                rx_back: &self.rx_back,
                tx_sub: &self.tx_sub,
                tx_supply: &self.tx_supply,
                tx_back: &self.tx_back,
                starved: &self.starved,
            }
        }
    }

    fn ticks() -> u64 {
        0
    }

    fn nanos() -> u64 {
        std::thread_local!(static NOW: core::cell::Cell<u64> = const { core::cell::Cell::new(0) });
        NOW.with(|n| {
            n.set(n.get() + 50_000);
            n.get()
        })
    }

    struct Rig {
        model: Model,
        wire: Wire<Model>,
        lane: &'static Lane,
        routed: Routed,
        rings: Vec<&'static RingRig>,
        commands: &'static Commands,
        stats: &'static Stats,
        bufs: Buffers,
        woken: Vec<u64>,
        _ena: ena::Ena<Model>,
    }

    fn ip_frame(
        src: ([u8; 6], [u8; 4]),
        dst: ([u8; 6], [u8; 4]),
        proto: u8,
        part: &[u8],
    ) -> Vec<u8> {
        let mut f = [dst.0.as_slice(), &src.0, &[8, 0]].concat();
        let total = (20 + part.len()) as u16;
        f.extend([
            0x45,
            0,
            (total >> 8) as u8,
            total as u8,
            0,
            0,
            0x40,
            0,
            64,
            proto,
            0,
            0,
        ]);
        f.extend([src.1, dst.1].concat());
        f.extend(part);
        f
    }

    fn tcp_part(sport: u16, dport: u16, flags: u8) -> Vec<u8> {
        let mut p = [sport.to_be_bytes(), dport.to_be_bytes()].concat();
        p.extend([0; 9]);
        p.extend([flags, 0, 0, 0, 0, 0, 0]);
        p
    }

    fn rig() -> Rig {
        rig_with(1500)
    }

    /// A rig whose device and consumers carry frames up to `mtu`.
    fn rig_with(mtu: u32) -> Rig {
        rig_mode(mtu, false, false, false)
    }

    /// A rig with the queue of sending in the device and the cells of the consumers pinned: the
    /// model reads the bodies of frames from the rings' memory by the addresses of the table.
    fn rig_llq(mtu: u32) -> Rig {
        rig_mode(mtu, true, true, true)
    }

    /// Where the memory of the ring of consumer `c` is for the device in the tests.
    const RING_PA: u64 = 0x4_5000_0000;

    /// A rig in a mode of the rows `llq`, `zc` and `txsum` of `netd.conf`.
    fn rig_mode(mtu: u32, llq: bool, zc: bool, txsum: bool) -> Rig {
        rig_mode_meta(mtu, llq, zc, txsum, false)
    }

    /// `rig_mode`, with a device that holds the meta descriptor between frames when `cached`
    /// (the device of AWS: the driver says `meta cached`).
    fn rig_mode_meta(mtu: u32, llq: bool, zc: bool, txsum: bool, cached: bool) -> Rig {
        let mem = region(IO_END, 0x4_3000_0000);
        let model = Model::new(
            mem,
            0,
            Scenario {
                llq,
                llq_window: llq,
                llq_accel: if cached {
                    1 << ena::admin::LLQ_LIMIT_TX_BURST
                } else {
                    Scenario::default().llq_accel
                },
                ..Scenario::default()
            },
        );
        let buffers = region(512 * BUFFER_LEN, 0x4_3200_0000);
        model.add_region(buffers);
        model.set_vectors(MSI);
        let bufs = Buffers {
            va: buffers.va,
            pa: buffers.pa,
            count: 512,
        };
        // SAFETY: the region is the model's heap block, which lives on.
        let mut ena = unsafe { ena::Ena::open(model.platform(), mem, 0) }.unwrap();
        ena.set_data_path(bufs, Some(ena::model::MSIX_TABLE))
            .unwrap();
        ena.set_mtu(mtu);
        let mut wire = Wire::new(model.platform(), mem, bufs);
        wire.set_frame_max(mtu as usize + 14);
        for _ in 0..2_000 {
            for _ in 0..200 {
                if matches!(ena.poll(), Event::Idle) {
                    break;
                }
            }
            model.advance(MS);
        }
        wire.sync(2, ena.io_info().expect("up"));
        let ports = Box::leak(vec![0u8; 131072].into_boxed_slice());
        let flows = Box::leak(vec![Flow::EMPTY; 4096].into_boxed_slice());
        let mut t = Tables::new(OWN, ports, Flows::new(flows, &SECRET), tag);
        let mut rings = Vec::new();
        for c in 0..3u8 {
            let rig: &'static RingRig =
                Box::leak(Box::new(RingRig::new(Layout::new(256, 64).unwrap())));
            rig.fill(&(0..256).collect::<Vec<_>>());
            let mut ring = rig.ring();
            ring.set_max_frame(mtu as usize + 14);
            if llq && zc {
                // The device addresses the ring at `RING_PA` and the page after page: the table
                // holds the address of each page of the array of cells.
                let pa = RING_PA + u64::from(c) * 0x100_0000;
                model.add_region(ena::Region {
                    va: rig.buf.as_ptr() as usize,
                    pa,
                    len: rig.layout.total(),
                });
                let table: &'static zc::Table = Box::leak(Box::new(zc::Table::new()));
                let first = rig.layout.tx_cells() / 4096;
                let pages: Vec<u64> = (0..rig.layout.tx_slots as usize * 2048 / 4096)
                    .map(|i| pa + ((first + i) * 4096) as u64)
                    .collect();
                assert!(table.push(&pages));
                ring.set_zc(table);
            }
            assert!(t.attach(c, 1, ring, BLOCK0 + 512 * u16::from(c)));
            rings.push(rig);
        }
        assert!(t.hold(1, Proto::Tcp, 8080, 1));
        assert!(t.join(1, 0) && t.join(1, 1));
        t.poll_rings(|_, _| panic!("a ring broke"));
        let lane: &'static Lane = Box::leak(Box::new(Lane {
            rx_ready: Spsc::new(),
            rx_back: Spsc::new(),
            tx_sub: Spsc::new(),
            tx_supply: Spsc::new(),
            tx_back: Spsc::new(),
            starved: AtomicBool::new(false),
        }));
        let mut r = Rig {
            model,
            wire,
            lane,
            routed: {
                let mut routed = Routed::new(t, ticks, nanos);
                routed.set_offload(llq && txsum);
                if mtu > 1500 {
                    routed.set_jumbo();
                }
                routed
            },
            rings,
            commands: Box::leak(Box::new(Commands::new())),
            stats: Box::leak(Box::new(Stats::new())),
            bufs,
            woken: Vec::new(),
            _ena: ena,
        };
        r.step();
        r
    }

    impl Rig {
        fn step(&mut self) -> Out {
            self.step_with(false)
        }

        fn step_with(&mut self, may_poll: bool) -> Out {
            let woken = &mut self.woken;
            self.routed.step(
                &mut self.wire,
                &self.lane.rings(),
                nanos(),
                self.commands,
                self.stats,
                may_poll,
                &mut |h| woken.push(h),
            )
        }

        fn buffer(&self, n: u16) -> &'static mut [u8] {
            // SAFETY: inside the buffers' block, nobody else touches it in the test.
            unsafe { virtio_net::rings::buffer_at(self.bufs.va, n) }
        }

        fn send(&self, c: usize, frame: &[u8], flags: u16) {
            self.rings[c].send(frame, flags);
        }
    }

    #[test]
    fn a_syn_for_a_held_port_goes_to_a_consumer_and_its_buffer_returns_to_the_queue() {
        let mut r = rig();
        let syn = ip_frame(PEER, ME, 6, &tcp_part(40000, 8080, 2));
        assert!(r.model.inject(&syn));
        let out = r.step();
        assert!(!out.passed && !out.broken);
        assert!(r.lane.rx_ready.is_empty(), "the stack does not see it");
        let (member, frames) = (0..2)
            .find_map(|c| {
                let (d, f) = r.rings[c].done(0);
                (d.len > 0).then_some((c, f))
            })
            .expect("a member got it");
        assert_eq!(frames, syn, "member {member}");
        assert_eq!(r.stats.rx_consumer.load(Relaxed), 1);
        // The buffer is the device's again: as many frames as buffers go through.
        for _ in 0..600 {
            assert!(
                r.model
                    .inject(&ip_frame(PEER, ME, 6, &tcp_part(40000, 8080, 0x10)))
            );
            r.step();
        }
        assert_eq!(r.wire.counts().doubles, 0);
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    /// The flags of the DONE entry that the member of `r` which got the frame has for it.
    fn done_flags(r: &Rig) -> u16 {
        (0..2)
            .find_map(|c| {
                let (d, _) = r.rings[c].done(0);
                (d.len > 0).then_some(d.flags)
            })
            .expect("a member got it")
    }

    #[test]
    fn tx_sum_reaches_the_receiver_as_done_sum_ok() {
        use virtio_net::frames::{fill_sums, verify_sums};
        for (zc, data, words) in [(false, 301, 5), (true, 1200, 8)] {
            let mut r = rig_mode(1500, true, zc, true);
            let mut frame = seg_options(2, data, words);
            frame[36..38].copy_from_slice(&8080u16.to_be_bytes());
            fill_sums(&mut frame);
            let expected = frame.clone();
            frame[50..52].fill(0);
            assert!(!verify_sums(&frame));
            r.send(2, &frame, sw::TX_SUM);
            r.step();
            r.step();
            assert_eq!(r.model.0.borrow().llq_summed, 1, "TX_SUM lost");
            let mut wire = r.model.0.borrow().llq_wire[0].clone();
            assert_eq!(wire, expected);
            // Reflect the two addresses. Their order leaves both sums
            // unchanged and the held port selects a receiving consumer.
            wire[..12].rotate_left(6);
            wire[26..34].rotate_left(4);
            assert!(verify_sums(&wire));
            for i in 0..2 {
                if i == 1 {
                    *wire.last_mut().unwrap() ^= 1;
                }
                assert!(r.model.inject_tcp(&wire));
                r.step();
                let (done, bytes) = (0..2)
                    .map(|c| r.rings[c].done(i))
                    .find(|(d, _)| d.len != 0)
                    .expect("consumer");
                assert_eq!(bytes, wire);
                assert_eq!(verify_sums(&bytes), i == 0);
                assert_eq!(
                    done.flags & sw::DONE_SUM_OK != 0,
                    i == 0,
                    "DONE_SUM_OK mismatch"
                );
            }
            assert!(r.model.violations().is_empty());
        }
    }

    #[test]
    fn a_segment_the_device_checked_goes_to_a_consumer_with_its_sum_vouched_for() {
        use virtio_net::frames::fill_sums;
        let whole = |proto: u8, part: &[u8]| {
            let mut f = ip_frame(PEER, ME, proto, part);
            fill_sums(&mut f);
            f
        };
        // The device checked the sums and the header is good: the flag, and the count.
        let mut r = rig();
        r.model.set_sum_checked(true);
        assert!(r.model.inject(&whole(6, &tcp_part(40000, 8080, 2))));
        r.step();
        assert_eq!(done_flags(&r) & sw::DONE_SUM_OK, sw::DONE_SUM_OK);
        assert_eq!(r.stats.sum_rx.load(Relaxed), 1);
        // The device said nothing of the sums: no flag (the stack sums the segment).
        let mut r = rig();
        assert!(r.model.inject(&whole(6, &tcp_part(40000, 8080, 2))));
        r.step();
        assert_eq!(done_flags(&r) & sw::DONE_SUM_OK, 0);
        assert_eq!(r.stats.sum_rx.load(Relaxed), 0);
        // The device checked, but the header of IPv4 is bad: its sum is looked at here.
        let mut r = rig();
        r.model.set_sum_checked(true);
        let mut bad = whole(6, &tcp_part(40000, 8080, 2));
        bad[14 + 10] ^= 1;
        assert!(r.model.inject(&bad));
        r.step();
        assert_eq!(done_flags(&r) & sw::DONE_SUM_OK, 0);
        assert_eq!(r.stats.sum_rx.load(Relaxed), 0);
    }

    #[test]
    fn a_frame_nothing_claims_goes_to_the_stack_with_its_bytes() {
        let mut r = rig();
        let udp = ip_frame(PEER, ME, 17, &[0, 5, 0, 6, 0, 12, 0, 0, 1, 2, 3, 4]);
        assert!(r.model.inject(&udp));
        let out = r.step();
        assert!(out.passed);
        let (n, len, _) = unpack_frame(r.lane.rx_ready.pop().expect("a frame"));
        assert_eq!(&r.buffer(n)[HDR_LEN..HDR_LEN + usize::from(len)], &udp[..]);
        r.lane.rx_back.push(u32::from(n));
        r.step();
        assert_eq!(r.wire.counts().doubles, 0);
    }

    #[test]
    fn a_frame_of_a_consumer_goes_out_on_its_account_and_the_account_closes() {
        let mut r = rig();
        let f = ip_frame(ME, PEER, 6, &tcp_part(BLOCK0 + 512 * 2 + 9, 80, 2));
        r.send(2, &f, sw::TX_FLAGS);
        r.step();
        r.step();
        assert_eq!(r.model.sent_frames().last().unwrap(), &f);
        assert_eq!(r.stats.tx_consumer.load(Relaxed), 1);
        // STATS: the bytes of a consumer's frame are those of the wire (#1274).
        assert_eq!(r.wire.counts().tx_bytes, f.len() as u64);
        r.model.advance(MS);
        r.step();
        assert_eq!(r.routed.inflight[2], 0, "the completion closed the account");
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    /// A TCP segment of `len` bytes in all (the Ethernet header included) from the peer to the
    /// port the members hold, with a pattern for the data.
    fn data_frame(len: usize, flags: u8) -> Vec<u8> {
        let mut part = tcp_part(40000, 8080, flags);
        part.extend((0..len - 14 - 20 - part.len()).map(|j| (j * 13 % 251) as u8));
        ip_frame(PEER, ME, 6, &part)
    }

    /// The frame that begins at entry `at` of a consumer's DONE (the entries of a chain joined),
    /// and the number of entries it took.
    fn chain(ring: &RingRig, at: u32) -> (Vec<u8>, u32) {
        let mut bytes = Vec::new();
        let mut k = 0;
        loop {
            let (d, b) = ring.done(at + k);
            bytes.extend(b);
            k += 1;
            if d.flags & sw::DONE_MORE == 0 {
                return (bytes, k);
            }
        }
    }

    /// The member of `r` that got a frame, and its entry count.
    fn member(r: &Rig) -> (usize, Vec<u8>, u32) {
        (0..2)
            .find_map(|c| {
                (r.rings[c].done(0).0.len > 0).then(|| {
                    let (f, k) = chain(r.rings[c], 0);
                    (c, f, k)
                })
            })
            .expect("a member got it")
    }

    #[test]
    fn a_frame_of_several_buffers_reaches_its_consumer_in_a_chain_of_cells_at_the_limit() {
        for len in [2037, 2049, 4200, 8192, 9015] {
            let mut r = rig_with(9001);
            let syn = ip_frame(PEER, ME, 6, &tcp_part(40000, 8080, 2));
            assert!(r.model.inject(&syn));
            r.step();
            let (who, _, _) = member(&r);
            let f = data_frame(len, 0x10);
            assert_eq!(f.len(), len);
            assert!(r.model.inject(&f), "{len}");
            let out = r.step();
            assert!(!out.passed && !out.broken, "{len}");
            let (got, k) = chain(r.rings[who], 1);
            assert_eq!(got, f, "{len}");
            assert_eq!(k as usize, len.div_ceil(2048), "{len}");
            assert_eq!(r.wire.counts().rx_big, u64::from(len > 2036), "{len}");
            assert_eq!(r.wire.counts().rx_dropped, 0, "{len}");
            assert!(r.lane.rx_ready.is_empty());
            assert_eq!(r.model.violations(), Vec::<String>::new());
        }
    }

    #[test]
    fn large_frames_go_through_two_wraps_of_the_queue_and_every_buffer_comes_back() {
        let mut r = rig_with(9001);
        assert!(
            r.model
                .inject(&ip_frame(PEER, ME, 6, &tcp_part(40000, 8080, 2)))
        );
        r.step();
        let (who, _, _) = member(&r);
        let ring = r.rings[who];
        let mut at = 1;
        for i in 0..300usize {
            let len = [3000, 9015, 2100, 5000][i % 4];
            assert!(r.model.inject(&data_frame(len, 0x10)), "frame {i}");
            r.step();
            let (got, k) = chain(ring, at);
            assert_eq!(got.len(), len, "frame {i}");
            at += k;
            // The consumer gives its cells back and takes the entries.
            ring.mem().store(sw::DONE_TAIL, at);
            ring.fill(&(0..k).map(|j| 100 + j).collect::<Vec<_>>());
            r.routed.tables.poll_rings(|_, _| panic!("a ring broke"));
        }
        assert_eq!(r.wire.counts().doubles, 0);
        assert_eq!(r.wire.counts().rx_dropped, 0);
        assert_eq!(r.model.rx_dropped(), 0);
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    #[test]
    fn a_frame_longer_than_the_consumers_interface_is_dropped_and_one_longer_than_the_device_never_comes()
     {
        // The device takes 9 001, the consumers 1 500.
        let mut r = rig_with(1500);
        r.model.0.borrow_mut().mtu = 9001;
        r.wire.set_frame_max(sw::BIG_FRAME_MAX);
        assert!(
            r.model
                .inject(&ip_frame(PEER, ME, 6, &tcp_part(40000, 8080, 2)))
        );
        r.step();
        let (who, _, _) = member(&r);
        assert!(r.model.inject(&data_frame(1515, 0x10)));
        r.step();
        assert_eq!(r.rings[who].done(1).0.len, 0, "nothing was delivered");
        assert_eq!(
            r.routed.tables.consumers[who]
                .as_ref()
                .unwrap()
                .ring
                .rx_long,
            1
        );
        assert!(r.model.inject(&data_frame(1514, 0x10)));
        r.step();
        assert_eq!(chain(r.rings[who], 1).0.len(), 1514);
        // Over the MTU of the device: the device drops it, nobody sees it.
        let mut r = rig_with(9001);
        assert!(!r.model.inject(&data_frame(9016, 0x10)));
        r.step();
        assert_eq!(r.model.rx_dropped(), 1);
        assert_eq!(r.wire.counts().rx_big, 0);
    }

    #[test]
    fn a_frame_for_the_stack_longer_than_its_mtu_is_dropped_and_counted() {
        let mut r = rig_with(9001);
        for len in [1515, 2036, 2037, 9015] {
            let mut udp = vec![0, 5, 0, 6, 0, 0, 0, 0];
            udp.extend(vec![7; len - 14 - 20 - 8]);
            let f = ip_frame(PEER, ME, 17, &udp);
            assert_eq!(f.len(), len);
            assert!(r.model.inject(&f), "{len}");
            let out = r.step();
            assert!(!out.passed, "{len}");
            assert!(r.lane.rx_ready.is_empty(), "{len}");
        }
        assert_eq!(r.stats.lane_oversize.load(Relaxed), 4);
        assert_eq!(r.wire.counts().doubles, 0);
        // A frame of 1 514 is the stack's as before.
        let mut udp = vec![0, 5, 0, 6, 0, 0, 0, 0];
        udp.extend(vec![7; 1514 - 14 - 20 - 8]);
        assert!(r.model.inject(&ip_frame(PEER, ME, 17, &udp)));
        assert!(r.step().passed);
    }

    #[test]
    fn a_large_frame_of_a_consumer_goes_out_as_one_frame_on_its_account_and_every_buffer_returns() {
        let mut r = rig_with(9001);
        let free = r.wire.tx_free();
        for len in [2037, 4614, 9015] {
            let mut part = tcp_part(BLOCK0 + 512 * 2 + 9, 80, 0x10);
            part.extend((0..len - 14 - 20 - part.len()).map(|j| (j * 3 % 251) as u8));
            let f = ip_frame(ME, PEER, 6, &part);
            assert_eq!(f.len(), len);
            let sent = r.model.sent_frames().len();
            // The flow of the consumer: its SYN first.
            r.send(
                2,
                &ip_frame(ME, PEER, 6, &tcp_part(BLOCK0 + 512 * 2 + 9, 80, 2)),
                sw::TX_FLAGS,
            );
            r.step();
            r.step();
            assert_eq!(r.routed.inflight[2], 0);
            r.rings[2].send_big(&f);
            r.step();
            let all = r.model.sent_frames();
            assert_eq!(all.len(), sent + 2, "{len}");
            assert_eq!(all.last().unwrap(), &f, "{len}");
            assert_eq!(
                r.routed.inflight[2] as usize,
                len.div_ceil(2036),
                "one for each buffer: {len}"
            );
            r.model.advance(MS);
            r.step();
            assert_eq!(
                r.routed.inflight[2], 0,
                "{len}: the completion closed the account"
            );
            assert_eq!(
                r.wire.tx_free(),
                free,
                "{len}: every buffer is back in the pool"
            );
        }
        assert_eq!(r.wire.counts().tx_big, 3);
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    /// The bytes one step copies when large frames wait on both sides. The step takes at most
    /// three large frames of each kind (the base share and the soft share of the bench image,
    /// where the clock never runs out inside a step), and every one is copied twice. The
    /// constant is the bound `docs/levels.md` states for the image of the measurement.
    const STEP_COPY_BOUND: usize = 2 * 6 * 9015;

    #[test]
    fn a_step_with_large_frames_on_both_sides_copies_no_more_than_the_stated_bound() {
        let mut r = rig_with(9001);
        assert!(
            r.model
                .inject(&ip_frame(PEER, ME, 6, &tcp_part(40000, 8080, 2)))
        );
        r.step();
        let flow = tcp_part(BLOCK0 + 512 * 2 + 9, 80, 2);
        r.send(2, &ip_frame(ME, PEER, 6, &flow), sw::TX_FLAGS);
        r.step();
        r.step();
        let mut part = tcp_part(BLOCK0 + 512 * 2 + 9, 80, 0x10);
        part.extend(vec![9u8; 9015 - 14 - 20 - part.len()]);
        let out = ip_frame(ME, PEER, 6, &part);
        assert_eq!(out.len(), 9015);
        for _ in 0..8 {
            r.rings[2].send_big(&out);
            assert!(r.model.inject(&data_frame(9015, 0x10)));
        }
        let before = r.wire.counts();
        r.step();
        let after = r.wire.counts();
        let (rx, tx) = (after.rx_big - before.rx_big, after.tx_big - before.tx_big);
        assert_eq!(
            (rx, tx),
            (3, 3),
            "the step takes three large frames of each kind"
        );
        let copied = 2 * (rx + tx) as usize * 9015;
        assert!(
            copied <= STEP_COPY_BOUND,
            "{rx} large frames in and {tx} out: {copied} bytes copied in one step"
        );
        // Drain: every frame arrives, so the bound limits a step and loses nothing.
        for _ in 0..8 {
            r.step();
            r.model.advance(MS);
        }
        assert_eq!(r.wire.counts().tx_dropped, 0);
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    /// A frame that waits because the pool has no buffer of sending is a wait for the queue;
    /// a wait for the next period is counted apart.
    #[test]
    fn a_frame_that_waits_for_the_queue_of_sending_is_counted_apart_from_a_wait_for_the_period() {
        let mut r = rig();
        r.step();
        let mut held = Vec::new();
        while let Some(n) = r.wire.tx_alloc() {
            held.push(n);
        }
        r.send(2, &ip_frame(ME, PEER, 17, &[0; 16]), sw::TX_FLAGS);
        r.step();
        assert_eq!(r.stats.cap_waits.load(Relaxed), 1);
        assert_eq!(r.stats.budget_waits.load(Relaxed), 0);
        for n in held {
            r.wire.tx_release(n);
        }
        r.step();
        assert_eq!(r.stats.cap_waits.load(Relaxed), 1);
    }

    #[test]
    fn a_large_frame_stays_in_its_ring_while_the_pool_has_fewer_buffers_than_a_chain_takes() {
        let mut r = rig_with(9001);
        // The consumer's SYN first, so that its flow is there.
        r.send(
            2,
            &ip_frame(ME, PEER, 6, &tcp_part(BLOCK0 + 512 * 2 + 9, 80, 2)),
            sw::TX_FLAGS,
        );
        r.step();
        r.step();
        // The pool is drained to four buffers: a frame of two may go, none of a chain of five is
        // taken (a frame taken and not queued is a frame lost, and TCP waits a timeout for it).
        let mut held = Vec::new();
        while r.wire.tx_free() > 4 {
            held.push(r.wire.tx_alloc().unwrap());
        }
        let mut part = tcp_part(BLOCK0 + 512 * 2 + 9, 80, 0x10);
        part.extend(vec![5u8; 3000]);
        let f = ip_frame(ME, PEER, 6, &part);
        let sent = r.model.sent_frames().len();
        r.rings[2].send_big(&f);
        r.step();
        assert_eq!(r.model.sent_frames().len(), sent, "waits in the ring");
        assert_eq!(r.wire.counts().tx_dropped, 0, "nothing was taken and lost");
        assert!(r.rings[2].mem().load(sw::TX_TAIL) < r.rings[2].mem().load(sw::TX_HEAD));
        for n in held {
            r.wire.tx_release(n);
        }
        r.step();
        r.step();
        assert_eq!(r.model.sent_frames().last().unwrap(), &f);
        assert_eq!(r.wire.counts().tx_dropped, 0);
    }

    #[test]
    fn a_large_frame_waits_for_buffers_it_cannot_have_and_is_dropped_whole_when_the_pair_is_down() {
        let mut r = rig_with(9001);
        // The pool has too few buffers: the frame goes nowhere and nothing leaks.
        let mut held = Vec::new();
        while r.wire.tx_free() >= 5 {
            held.push(r.wire.tx_alloc().unwrap());
        }
        let free = r.wire.tx_free();
        let f = ip_frame(ME, PEER, 6, &tcp_part(BLOCK0 + 512 * 2 + 9, 80, 2));
        let mut big = f.clone();
        big.resize(9015, 0);
        assert_eq!(r.wire.submit_big(&big, 2), 0);
        assert_eq!(r.wire.tx_free(), free);
        assert_eq!(r.wire.counts().tx_dropped, 1);
        for n in held {
            r.wire.tx_release(n);
        }
        // A pair that is down takes none either.
        r.wire.sync(3, ena::io::Info::default());
        let free = r.wire.tx_free();
        assert_eq!(r.wire.submit_big(&big, 2), 0);
        assert_eq!(r.wire.tx_free(), free);
    }

    #[test]
    fn a_frame_of_a_consumer_for_the_shared_address_is_turned_into_the_tables() {
        let mut r = rig();
        // To a port the other member holds: the frame goes into its ring and stays off the device.
        let f = ip_frame(ME, ME, 6, &tcp_part(BLOCK0 + 512 * 2 + 1, 8080, 2));
        let sent = r.model.sent_frames().len();
        r.send(2, &f, sw::TX_FLAGS);
        r.step();
        assert_eq!(r.model.sent_frames().len(), sent, "the wire sees none");
        assert_eq!(r.stats.hairpin.load(Relaxed), 1);
        assert!(
            r.rings[..2].iter().any(|g| g.done(0).0.len > 0) || !r.lane.rx_ready.is_empty(),
            "a member or the stack got it"
        );
    }

    #[test]
    fn an_entry_that_asks_for_the_offload_is_refused_and_counted() {
        let mut r = rig();
        let f = ip_frame(ME, PEER, 6, &tcp_part(BLOCK0 + 512 * 2 + 9, 80, 2));
        let sent = r.model.sent_frames().len();
        r.send(2, &f, sw::TX_SUM);
        r.step();
        r.step();
        assert_eq!(r.model.sent_frames().len(), sent);
        assert_eq!(r.routed.tables.refused[Reason::Sum as usize], 1);
        assert_eq!(r.stats.tx_refused.load(Relaxed), 1);
    }

    #[test]
    fn a_frame_of_the_stack_goes_out_and_its_share_is_counted_with_the_account() {
        let mut r = rig();
        let f = ip_frame(ME, PEER, 17, &[0, 5, 0, 6, 0, 12, 0, 0, 1, 2, 3, 4]);
        let b = r.lane.tx_supply.pop().expect("a lent buffer");
        assert!(
            r.lane.tx_supply.len() <= STACK_SHARE,
            "the stack's share is below the pool"
        );
        r.buffer(b as u16)[HDR_LEN..HDR_LEN + f.len()].copy_from_slice(&f);
        r.lane
            .tx_sub
            .push(pack_frame(b as u16, f.len() as u16, false));
        r.step();
        assert_eq!(r.model.sent_frames().last().unwrap(), &f);
        assert_eq!(r.routed.inflight[STACK], 1);
        r.model.advance(MS);
        r.step();
        assert_eq!(r.routed.inflight[STACK], 0);
    }

    #[test]
    fn a_stack_that_holds_its_share_is_lent_no_more_so_the_consumers_keep_buffers() {
        let r = rig();
        assert_eq!(r.lane.tx_supply.len(), STACK_SHARE);
        assert!(r.wire.tx_free() >= TX_BUFFERS - STACK_SHARE);
    }

    #[test]
    fn a_sleeping_consumer_with_news_is_woken_once_and_the_switch_may_sleep_when_idle() {
        let mut r = rig();
        for c in 0..2 {
            r.routed.tables.consumers[c].as_mut().unwrap().wake = 77 + c as u64;
            r.rings[c].mem().store(sw::CONSUMER_IDLE, 1);
        }
        let syn = ip_frame(PEER, ME, 6, &tcp_part(40000, 8080, 2));
        assert!(r.model.inject(&syn));
        r.step();
        assert_eq!(r.woken.len(), 1, "told once: {:?}", r.woken);
        assert!(r.woken[0] == 77 || r.woken[0] == 78);
        let out = r.step();
        assert!(!out.more, "idle: nothing left to do");
        assert!(r.routed.idle_set);
        assert_eq!(r.woken.len(), 1, "no news, no second wake");
    }

    fn idle_word(r: &Rig, c: usize) -> u32 {
        r.rings[c].mem().load(sw::SWITCH_IDLE)
    }

    #[test]
    fn an_interrupt_that_finds_a_consumer_running_starts_the_polling_and_the_rings_say_so() {
        let mut r = rig();
        let syn = ip_frame(PEER, ME, 6, &tcp_part(40000, 8080, 2));
        assert!(r.model.inject(&syn));
        // No interrupt waits for its acknowledgement: nothing to hold closed.
        let out = r.step_with(false);
        assert!(!out.poll && !r.routed.polling());
        let again = r.step_with(false);
        assert!(!again.more && !again.poll);
        assert_eq!(idle_word(&r, 0), sw::SWITCH_ASLEEP, "the old way: poke me");
        // The interrupt came while the consumers run (no idle flag is up).
        let syn = ip_frame(PEER, ME, 6, &tcp_part(40001, 8080, 2));
        assert!(r.model.inject(&syn));
        let mut last = r.step_with(true);
        while last.more {
            last = r.step_with(true);
        }
        assert!(last.poll && r.routed.polling());
        for c in 0..2 {
            assert_eq!(
                idle_word(&r, c),
                sw::SWITCH_POLLING,
                "ring {c}: poke at the sleep"
            );
        }
        // The polling goes on across passes that move frames, with no interrupt owed.
        let syn = ip_frame(PEER, ME, 6, &tcp_part(40002, 8080, 2));
        assert!(r.model.inject(&syn));
        let mut last = r.step_with(false);
        while last.more {
            last = r.step_with(false);
        }
        assert!(last.poll, "a pass that moved a frame goes on polling");
    }

    #[test]
    fn a_polling_that_finds_no_frame_for_the_quiet_passes_ends_and_the_rings_say_asleep() {
        let mut r = rig();
        let syn = ip_frame(PEER, ME, 6, &tcp_part(40000, 8080, 2));
        assert!(r.model.inject(&syn));
        let mut last = r.step_with(true);
        while last.more {
            last = r.step_with(true);
        }
        assert!(last.poll);
        // One quiet pass: still polling. The second ends it, and a flush pokes again.
        let one = r.step_with(false);
        assert!(
            one.poll,
            "one quiet pass leaves the polling on, {BATCH_QUIET} end it"
        );
        let two = r.step_with(false);
        assert!(!two.poll && !r.routed.polling());
        assert_eq!(idle_word(&r, 0), sw::SWITCH_ASLEEP);
    }

    #[test]
    fn a_consumer_that_goes_to_sleep_ends_the_polling_at_the_next_pass() {
        let mut r = rig();
        let syn = ip_frame(PEER, ME, 6, &tcp_part(40000, 8080, 2));
        assert!(r.model.inject(&syn));
        let mut last = r.step_with(true);
        while last.more {
            last = r.step_with(true);
        }
        assert!(last.poll);
        // Every consumer sleeps (the poke of the one that did said so): the switch opens up.
        for ring in &r.rings {
            ring.mem().store(sw::CONSUMER_IDLE, 1);
        }
        let out = r.step_with(false);
        assert!(!out.poll && !out.more && !r.routed.polling());
        assert_eq!(idle_word(&r, 0), sw::SWITCH_ASLEEP);
    }

    #[test]
    fn a_timer_request_survives_the_end_of_the_polling_that_held_the_timer() {
        use crate::books::Alarm;
        use crate::ring::BATCH_PERIOD_NS;
        let mut r = rig();
        // The kernel's timer as the switch thread sees it: one deadline, set or cancelled.
        let mut timer: Option<u64> = None;
        let mut alarm = Alarm::new();
        let syn = ip_frame(PEER, ME, 6, &tcp_part(40000, 8080, 2));
        assert!(r.model.inject(&syn));
        let mut last = r.step_with(true);
        while last.more {
            last = r.step_with(true);
        }
        assert!(last.poll);
        let now = 10 * MS;
        // The polling holds the timer for the pass of its period.
        alarm.begin();
        alarm.poll(now + BATCH_PERIOD_NS, &mut |t| {
            timer = t;
            true
        });
        assert_eq!(timer, Some(now + BATCH_PERIOD_NS));
        // A consumer spent its share: its entries wait for the next period, 600 us away, later
        // than the polling's deadline. Every consumer then sleeps and the polling ends.
        for ring in &r.rings {
            ring.mem().store(sw::CONSUMER_IDLE, 1);
        }
        let later = now + 100_000;
        alarm.begin();
        alarm.request(later + 600_000, &mut |t| {
            timer = t;
            true
        });
        let out = r.step_with(false);
        assert!(!out.poll);
        alarm.polling_ended(&mut |t| {
            timer = t;
            true
        });
        assert_eq!(
            timer,
            Some(later + 600_000),
            "the request of the period is not lost with the polling's timer"
        );
    }

    #[test]
    fn a_sleeping_consumer_leaves_the_interrupt_to_the_old_way() {
        let mut r = rig();
        for ring in &r.rings {
            ring.mem().store(sw::CONSUMER_IDLE, 1);
        }
        let syn = ip_frame(PEER, ME, 6, &tcp_part(40000, 8080, 2));
        assert!(r.model.inject(&syn));
        let mut last = r.step_with(true);
        while last.more {
            last = r.step_with(true);
        }
        assert!(
            !last.poll,
            "the consumer is woken, and the interrupt opens as before"
        );
    }

    #[test]
    fn a_reset_ends_the_polling() {
        let mut r = rig();
        let syn = ip_frame(PEER, ME, 6, &tcp_part(40000, 8080, 2));
        assert!(r.model.inject(&syn));
        let mut last = r.step_with(true);
        while last.more {
            last = r.step_with(true);
        }
        assert!(r.routed.polling());
        let info = r._ena.io_info().expect("up");
        r.wire.sync(3, info);
        r.step_with(false);
        r.wire.sync(4, info);
        let out = r.step_with(false);
        assert!(
            !r.routed.polling() || out.poll,
            "the state follows the consumers again"
        );
    }

    #[test]
    fn a_reset_with_buffers_in_flight_closes_every_account() {
        let mut r = rig();
        // Frames queued and not completed: the model does not advance.
        for k in 0..3u16 {
            let f = ip_frame(ME, PEER, 6, &tcp_part(BLOCK0 + 512 * 2 + 9 + k, 80, 2));
            r.send(2, &f, sw::TX_FLAGS);
        }
        r.step();
        assert!(
            r.routed.inflight.iter().sum::<u16>() > 0,
            "frames are in flight"
        );
        let free_before = r.wire.tx_free();
        // The admin side takes the pair down, then up again.
        let info = r._ena.io_info().expect("up");
        r.wire.sync(3, info);
        r.step();
        assert_eq!(r.routed.inflight, [0; MAX_CONSUMERS + 1], "down");
        r.wire.sync(4, info);
        r.step();
        assert_eq!(r.routed.inflight, [0; MAX_CONSUMERS + 1], "up");
        assert!(
            r.wire.tx_free() >= free_before,
            "the buffers are back in the pool"
        );
        // A consumer sends again and its account counts from zero.
        let f = ip_frame(ME, PEER, 6, &tcp_part(BLOCK0 + 512 * 2 + 40, 80, 2));
        r.send(2, &f, sw::TX_FLAGS);
        r.step();
        r.step();
        assert!(r.routed.inflight[2] <= 1);
    }

    #[test]
    fn a_full_queue_drops_the_frame_and_opens_no_account() {
        let mut r = rig();
        let mut n = Vec::new();
        while let Some(b) = r.wire.tx_alloc() {
            n.push(b);
        }
        // Take the pair down so that every submit is refused.
        let info = r._ena.io_info().expect("up");
        r.wire.sync(3, info);
        let b = n.pop().unwrap();
        assert!(!r.wire.submit(b, 60, 2), "refused");
        assert_eq!(r.wire.counts().tx_dropped, 1);
        assert_eq!(r.routed.inflight[2], 0);
    }

    #[test]
    fn a_consumer_that_detaches_and_a_new_one_on_its_number_start_with_an_empty_account() {
        let mut r = rig();
        let f = ip_frame(ME, PEER, 6, &tcp_part(BLOCK0 + 512 * 2 + 9, 80, 2));
        r.send(2, &f, sw::TX_FLAGS);
        r.step();
        assert_eq!(r.routed.inflight[2], 1);
        // The completion arrives after the consumer left: the account still closes.
        r.routed.tables.consumers[2] = None;
        r.model.advance(MS);
        r.step();
        assert_eq!(r.routed.inflight[2], 0);
        let rig2: &'static RingRig =
            Box::leak(Box::new(RingRig::new(Layout::new(256, 64).unwrap())));
        rig2.fill(&(0..64).collect::<Vec<_>>());
        assert!(r.routed.tables.attach(2, 2, rig2.ring(), BLOCK0 + 512 * 2));
        let g = ip_frame(ME, PEER, 6, &tcp_part(BLOCK0 + 512 * 2 + 10, 80, 2));
        rig2.send(&g, sw::TX_FLAGS);
        r.step();
        r.step();
        assert_eq!(r.model.sent_frames().last().unwrap(), &g);
    }

    /// The entries the switch refused are counted whatever the reason: one a rule of the tables
    /// refuses (a sum asked of a device that does not sum) and one the ring does not take (flags
    /// no entry has), for the line `net: cost d`.
    #[test]
    fn every_refused_entry_is_counted_for_the_console() {
        let mut r = rig_mode(1500, true, false, false);
        assert_eq!(r.routed.refused(), 0);
        let f = seg(2, 100);
        r.send(2, &f, sw::TX_SUM);
        r.step();
        assert_eq!(r.routed.refused(), 1, "a sum the device does not make");
        r.send(2, &f, 0x7000);
        r.step();
        assert_eq!(r.routed.refused(), 2, "flags no entry has");
    }

    /// Whether the sum of the TCP segment of an IPv4 frame holds.
    fn tcp_sum_holds(frame: &[u8]) -> bool {
        let end = 14 + usize::from(u16::from_be_bytes([frame[16], frame[17]]));
        let mut sum: u32 = 6 + (end - 34) as u32;
        for i in (26..34).step_by(2) {
            sum += u32::from(frame[i]) << 8 | u32::from(frame[i + 1]);
        }
        for i in (34..end).step_by(2) {
            sum += u32::from(frame[i]) << 8 | u32::from(frame.get(i + 1).copied().unwrap_or(0));
        }
        while sum > 0xFFFF {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        sum == 0xFFFF
    }

    /// A segment of a consumer with `TX_SUM` whose TCP header is `words` words long.
    fn seg_options(c: usize, data: usize, words: u8) -> Vec<u8> {
        let mut part = tcp_part(BLOCK0 + 512 * c as u16 + 9, 80, 2);
        part[12] = words << 4;
        part.extend((20..usize::from(words) * 4).map(|i| i as u8));
        part.extend((0..data).map(|i| (i * 7 % 251) as u8));
        ip_frame(ME, PEER, 6, &part)
    }

    /// The device holds the meta descriptor between frames, and a consumer that leaves and a
    /// new one on its number (another generation) send segments with `TX_SUM`: every frame
    /// reaches the wire with the sum of its segment right, whichever meta descriptor the device
    /// holds when the new consumer's first frame comes (the same lengths of headers as the old
    /// one's last frame, or others).
    #[test]
    fn a_new_consumer_after_a_detach_gets_its_segments_summed_with_the_meta_the_device_holds() {
        for zc in [false, true] {
            for (first, second) in [(5u8, 5u8), (5, 8), (8, 8), (8, 5)] {
                let mut r = rig_mode_meta(1500, true, zc, true, true);
                // Frames without a sum between the two make no difference to the cache.
                for words in [first, first, 5, first] {
                    let f = seg_options(2, 100, words);
                    r.send(2, &f, sw::TX_SUM);
                    r.step();
                    r.step();
                    let sent = r.model.0.borrow().llq_wire.last().unwrap().clone();
                    assert!(tcp_sum_holds(&sent), "gen 1: {zc} {first} {second} {words}");
                    let plain = seg(2, 40);
                    r.send(2, &plain, sw::TX_FLAGS);
                    r.step();
                    r.step();
                }
                r.routed.tables.detach(2).expect("attached");
                r.model.advance(MS);
                r.step();
                let rig2: &'static RingRig =
                    Box::leak(Box::new(RingRig::new(Layout::new(256, 64).unwrap())));
                rig2.fill(&(0..64).collect::<Vec<_>>());
                let mut ring = rig2.ring();
                ring.set_max_frame(1514);
                if zc {
                    let pa = RING_PA + 0x800_0000;
                    r.model.add_region(ena::Region {
                        va: rig2.buf.as_ptr() as usize,
                        pa,
                        len: rig2.layout.total(),
                    });
                    let table: &'static zc::Table = Box::leak(Box::new(zc::Table::new()));
                    let firstp = rig2.layout.tx_cells() / 4096;
                    let pages: Vec<u64> = (0..rig2.layout.tx_slots as usize * 2048 / 4096)
                        .map(|i| pa + ((firstp + i) * 4096) as u64)
                        .collect();
                    assert!(table.push(&pages));
                    ring.set_zc(table);
                }
                assert!(r.routed.tables.attach(2, 2, ring, BLOCK0 + 512 * 2));
                for words in [second, second, first] {
                    let f = seg_options(2, 100, words);
                    rig2.send(&f, sw::TX_SUM);
                    r.step();
                    r.step();
                    let sent = r.model.0.borrow().llq_wire.last().unwrap().clone();
                    assert!(tcp_sum_holds(&sent), "gen 2: {zc} {first} {second} {words}");
                }
                assert_eq!(
                    r.model.0.borrow().llq_summed,
                    4 + 3,
                    "{zc} {first} {second}"
                );
                assert_eq!(
                    r.model.violations(),
                    Vec::<String>::new(),
                    "{zc} {first} {second}"
                );
            }
        }
    }

    /// A large frame of a consumer with `TX_SUM` (the stack of a consumer on the interface of
    /// large frames sends its segments of 9 000 bytes so: the device sums them), on the copy path
    /// and on the zero-copy path, whichever meta descriptor the device holds, and then a small
    /// one: each reaches the wire whole with the sum of its segment right. Fails under
    /// `break-sum-big-refused`.
    #[test]
    fn a_large_frame_with_tx_sum_reaches_the_wire_with_its_sum_right() {
        for zc in [false, true] {
            let mut r = rig_mode_meta(9001, true, zc, true, true);
            let mut sizes = [5349usize, 8949, 100, 8949, 3000].into_iter();
            for words in [5u8, 8, 8, 5, 8] {
                let data = sizes.next().unwrap();
                let f = seg_options(2, data, words);
                assert!(f.len() > 2048 || data == 100);
                let before = r.model.sent_frames().len();
                if f.len() > 2048 {
                    r.rings[2].send_big_flagged(&f, sw::TX_SUM);
                } else {
                    r.send(2, &f, sw::TX_SUM);
                }
                for _ in 0..3 {
                    r.step();
                    r.model.advance(MS);
                }
                assert_eq!(
                    r.model.sent_frames().len(),
                    before + 1,
                    "zc {zc} data {data}: on the wire"
                );
                let got = r.model.0.borrow().llq_wire.last().unwrap().clone();
                assert_eq!(got.len(), f.len(), "zc {zc} data {data}: whole");
                assert_eq!(got[..50], f[..50], "zc {zc} data {data}: the headers");
                assert_eq!(got[54..], f[54..], "zc {zc} data {data}: the data");
                assert!(tcp_sum_holds(&got), "zc {zc} data {data} words {words}");
            }
            assert_eq!(r.model.violations(), Vec::<String>::new(), "zc {zc}");
        }
    }

    // The frames the device reads from the cells of a consumer (kernel decision llq, 2026-12-18).

    /// A TCP segment of consumer `c` with `data` bytes of data, its data offset right.
    fn seg(c: usize, data: usize) -> Vec<u8> {
        let mut part = tcp_part(BLOCK0 + 512 * c as u16 + 9, 80, 2);
        part[12] = 0x50;
        part.extend((0..data).map(|i| (i * 7 % 251) as u8));
        ip_frame(ME, PEER, 6, &part)
    }

    /// The `TX_TAIL` the switch showed the consumer.
    fn tx_tail(r: &Rig, c: usize) -> u32 {
        r.rings[c].mem().load(sw::TX_TAIL)
    }

    /// Every combination of the rows `llq`, `zc` and `txsum` carries the same frames to the
    /// device whole: a segment with a body, one with `TX_SUM` (taken only with `txsum`, refused
    /// otherwise), and what each mode copies (the body only when `zc` is off).
    #[test]
    fn every_mode_of_the_rows_sends_the_frames_whole() {
        for (llq, zc, txsum) in [
            (false, false, false),
            (true, false, false),
            (true, false, true),
            (true, true, false),
            (true, true, true),
        ] {
            let mut r = rig_mode(1500, llq, zc, txsum);
            let f = seg(2, 1200);
            r.send(2, &f, sw::TX_FLAGS);
            r.step();
            r.step();
            assert_eq!(
                r.model.sent_frames().last().unwrap(),
                &f,
                "{llq} {zc} {txsum}"
            );
            let copied = r.routed.tx_copied;
            if llq && zc {
                assert_eq!(copied, 54, "only the headers: {llq} {zc} {txsum}");
            } else {
                assert_eq!(copied, f.len() as u64, "{llq} {zc} {txsum}");
            }
            assert_eq!(
                r.model.0.borrow().llq_headers.len(),
                usize::from(llq),
                "the queue in the device: {llq} {zc} {txsum}"
            );
            // An entry with a sum to complete.
            let g = seg(2, 300);
            let before = r.model.sent_frames().len();
            r.send(2, &g, sw::TX_SUM);
            r.step();
            r.step();
            if llq && txsum {
                assert_eq!(
                    r.model.sent_frames().len(),
                    before + 1,
                    "{llq} {zc} {txsum}"
                );
                let descs = r.model.0.borrow().llq_descs.clone();
                let first = descs.last().unwrap().last().copied().unwrap();
                assert_ne!(first[1] & 1 << 14, 0, "the device sums: {llq} {zc} {txsum}");
            } else {
                assert_eq!(
                    r.model.sent_frames().len(),
                    before,
                    "refused: {llq} {zc} {txsum}"
                );
                assert_eq!(r.routed.tables.refused[Reason::Sum as usize], 1);
            }
            assert_eq!(
                r.model.violations(),
                Vec::<String>::new(),
                "{llq} {zc} {txsum}"
            );
        }
    }

    #[test]
    fn a_frame_of_a_cell_goes_with_its_headers_in_the_line_and_its_body_by_address() {
        let mut r = rig_llq(1500);
        let f = seg(2, 1000);
        r.send(2, &f, sw::TX_FLAGS);
        r.step();
        assert_eq!(r.model.sent_frames().last().unwrap(), &f);
        // The line holds the 54 bytes of headers, the cell the rest: no copy of the body.
        assert_eq!(r.model.0.borrow().llq_headers.last().unwrap()[..], f[..54]);
        assert_eq!(r.wire.counts().tx, 1);
        // Entries stay in the ring until the device completes the frame: the first step sent
        // it, the next one saw the completion.
        assert_eq!(tx_tail(&r, 2), 0, "the cell is the device's still");
        r.step();
        assert_eq!(tx_tail(&r, 2), 1, "the completion freed the entry");
        assert_eq!(r.routed.inflight[2], 0);
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    #[test]
    fn pad_waits_for_the_last_frame_before_wrap() {
        let mut r = rig_llq(9001);
        r.routed.queue_padding = true;
        let f = seg(2, 5400);
        let ring = r.rings[2];
        for _ in 0..19 {
            ring.send_big(&f);
            r.step();
            r.step();
        }
        r.model.set(|s| s.lose_tx_completions = true);
        ring.send_big(&f);
        ring.send_big(&f);
        let m = ring.mem();
        let pad = ring.layout.tx_entry(63);
        m.store(pad, u32::from(sw::TX_PAD) << 16);
        m.store(pad + 4, 1);
        m.store(sw::TX_HEAD, 64);
        ring.send_big(&f);
        r.step();
        assert_eq!(r.model.held(), 3);
        assert_eq!(tx_tail(&r, 2), 57);
        for tail in [60, 64, 67] {
            r.model.release_oldest();
            r.step();
            assert_eq!(tx_tail(&r, 2), tail, "release only completed cells");
        }
        assert!(r.model.violations().is_empty());
    }

    /// Hold completions through a pad and the first frame after it.
    /// `break-zc-pad-wait` restores the immediate retries.
    #[test]
    fn delayed_completions_at_a_jumbo_wrap_leave_no_empty_idle_passes() {
        for enabled in [false, true] {
            let mut r = rig_llq(9001);
            r.routed.queue_padding = enabled;
            let f = seg(2, 5400);
            let ring = r.rings[2];
            for _ in 0..20 {
                ring.send_big(&f);
                r.step();
                r.step();
            }
            assert_eq!(tx_tail(&r, 2), 60);
            r.model.set(|s| s.lose_tx_completions = true);
            ring.send_big(&f);
            let m = ring.mem();
            let pad = ring.layout.tx_entry(63);
            m.store(pad, u32::from(sw::TX_PAD) << 16);
            m.store(pad + 4, 1);
            m.store(sw::TX_HEAD, 64);
            ring.send_big(&f);
            let mut empty = 0;
            let wakes = r.woken.len();
            let before = r.model.0.borrow().reg_writes;
            for _ in 0..16 {
                let tx = r.wire.counts().tx;
                let out = r.step();
                empty += usize::from(out.why.idle && r.wire.counts().tx == tx);
                if !out.more {
                    break;
                }
            }
            assert_eq!(tx_tail(&r, 2), 60, "no premature reuse");
            assert_eq!(
                empty,
                if enabled { 0 } else { 15 },
                "empty idle passes at wrap"
            );
            assert_eq!(r.model.held(), if enabled { 2 } else { 1 });
            assert_eq!(r.model.0.borrow().reg_writes - before, 1, "one TX doorbell");
            assert_eq!(r.woken.len(), wakes);
            r.model.set(|s| s.lose_tx_completions = false);
            r.model.release_held();
            for _ in 0..4 {
                r.step();
            }
            assert_eq!(tx_tail(&r, 2), 67);
            assert_eq!(
                r.model.0.borrow().reg_writes - before,
                if enabled { 1 } else { 2 }
            );
            assert_eq!(r.model.sent_frames(), vec![f; 22]);
            assert!(r.model.violations().is_empty());
        }
    }

    /// A step with large frames of consumers on the zero-copy path copies their headers and
    /// nothing else: at most 94 bytes a frame, against the 2 x 9 015 of the copy path (the bound
    /// of `docs/levels.md`). Fails under `break-zc-copies-body`.
    #[test]
    fn a_step_of_large_frames_on_the_zero_copy_path_copies_only_their_headers() {
        let mut r = rig_llq(9001);
        let f = seg(2, 9015 - 54);
        assert_eq!(f.len(), 9015);
        for _ in 0..8 {
            r.rings[2].send_big(&f);
        }
        let (before, copied) = (r.wire.counts().tx_big, r.routed.tx_copied);
        r.step();
        let frames = r.model.sent_frames().len();
        assert!(frames >= 3, "the step takes large frames");
        let bytes = r.routed.tx_copied - copied;
        assert!(
            bytes <= frames as u64 * crate::switchlogic::ring::ZC_HEAD_MAX as u64,
            "{frames} frames of 9 015 bytes: {bytes} bytes copied in one step"
        );
        assert_eq!(
            r.wire.counts().tx_big,
            before,
            "no frame of several buffers"
        );
        for _ in 0..12 {
            r.step();
            r.model.advance(MS);
        }
        assert_eq!(r.model.sent_frames().len(), 8);
        assert!(r.model.sent_frames().iter().all(|s| s == &f));
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    #[test]
    fn a_large_frame_goes_in_pieces_by_address_with_no_copy_of_its_body() {
        let mut r = rig_llq(9001);
        let f = seg(1, 8960);
        assert_eq!(f.len(), 9014);
        r.rings[1].send_big(&f);
        r.step();
        assert_eq!(r.model.sent_frames().last().unwrap(), &f);
        assert_eq!(
            r.routed.tables.consumers[1]
                .as_ref()
                .unwrap()
                .ring
                .zc_in_flight(),
            1
        );
        r.step();
        assert_eq!(tx_tail(&r, 1), sw::cells(f.len()));
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    /// The headers the device reads are the ones the switch checked, whatever the consumer
    /// writes into its cell after the check. Fails under `break-zc-header-from-cell`.
    #[test]
    fn the_headers_of_the_line_are_the_checked_copy_whatever_the_cell_says_now() {
        let mut r = rig_llq(1500);
        let f = seg(2, 500);
        r.send(2, &f, sw::TX_FLAGS);
        r.routed.tables.consumers[2].as_mut().unwrap().ring.poll();
        let Tx::Cells(z) = r.routed.tables.consumers[2]
            .as_mut()
            .unwrap()
            .ring
            .take_tx_zc(&mut r.routed.scratch)
        else {
            panic!("a frame of cells");
        };
        // The consumer changes the destination address in its cell after the check began.
        let mut evil = f.clone();
        evil[30..34].copy_from_slice(&[10, 9, 9, 9]);
        r.rings[2].mem().write(z.cell, &evil[..54]);
        let lane = r.lane;
        r.routed
            .consumer_zc(&mut r.wire, &lane.rings(), r.stats, 2, z);
        r.step();
        assert_eq!(r.model.0.borrow().llq_headers.last().unwrap()[..], f[..54]);
    }

    /// A run of cells over the end of the array breaks the ring (it is no frame); the check is
    /// the descriptor rule of `take_big`. Fails under `break-zc-cell-unchecked`.
    #[test]
    fn a_run_of_cells_over_the_end_of_the_array_breaks_the_ring() {
        let mut r = rig_llq(9001);
        // 62 entries go first: the next run of 5 entries crosses the end of the 64.
        for _ in 0..62 {
            r.send(0, &seg(0, 10), sw::TX_FLAGS);
            r.step();
            r.step();
        }
        let f = seg(0, 8000);
        // The entry of 5 cells at index 62 and the bytes of the two cells that exist.
        let m = r.rings[0].mem();
        let head = m.load(sw::TX_HEAD);
        let first = sw::TxEntry {
            len: f.len() as u16,
            flags: sw::TX_FLAGS,
            spare: 0,
        };
        m.write(r.rings[0].layout.tx_entry(head), &first.to_bytes());
        for i in 1..5 {
            m.write(r.rings[0].layout.tx_entry(head + i), &[0; 8]);
        }
        m.write(r.rings[0].layout.tx_cell(head), &f[..4096]);
        m.store(sw::TX_HEAD, head + 5);
        r.step();
        assert!(
            r.routed.tables.consumers[0]
                .as_ref()
                .unwrap()
                .ring
                .is_broken(),
            "the run crosses the end of the array"
        );
        assert_ne!(r.model.sent_frames().last().unwrap(), &f);
    }

    /// A consumer that leaves while the device holds a frame of its cells is answered after the
    /// last completion. Fails under `break-zc-unpin-in-flight`.
    #[test]
    fn a_consumer_that_leaves_with_a_frame_at_the_device_is_answered_after_its_completion() {
        let mut r = rig_llq(1500);
        r.send(2, &seg(2, 800), sw::TX_FLAGS);
        r.step();
        assert_eq!(
            r.routed.tables.consumers[2]
                .as_ref()
                .unwrap()
                .ring
                .zc_in_flight(),
            1
        );
        assert!(
            r.commands
                .to_switch
                .push(commands::Command::Detach { consumer: 2 })
        );
        r.step();
        assert!(
            r.commands.to_stack.pop().is_none(),
            "the answer waits for the device"
        );
        r.step();
        assert!(matches!(
            r.commands.to_stack.pop(),
            Some(commands::Back::Detached { consumer: 2, .. })
        ));
    }

    /// A frame of cells for the tables (a hairpin to a member of the group) is checked once, and
    /// goes out of the cells by the copy: the checks and what they count move once. Fails under
    /// `break-zc-checks-twice`.
    #[test]
    fn a_frame_of_cells_that_goes_by_the_copy_is_checked_once() {
        let mut r = rig_llq(1500);
        // A SYN from consumer 2 to the shared address and the port the group holds.
        let mut part = tcp_part(BLOCK0 + 512 * 2 + 9, 8080, 2);
        part[12] = 0x50;
        part.extend([1u8; 300]);
        let f = ip_frame(ME, ME, 6, &part);
        let before = r.routed.tables.checks;
        r.send(2, &f, sw::TX_FLAGS);
        r.step();
        assert_eq!(r.routed.tables.checks - before, 1);
        assert_eq!(r.stats.hairpin.load(Relaxed), 1);
        assert_eq!(
            r.model.sent_frames().len(),
            0,
            "it never reaches the device"
        );
    }

    /// A frame of the stack with a partial sum (the device sums, ATTACH said `offload`) goes
    /// out with the sums asked of the device: the stack of the service leaves the sum of the
    /// pseudo-header, and a frame the device does not sum leaves the segment wrong (a session of
    /// the stack, SSH, never opens). Fails under `break-stack-sum-ignored`.
    #[test]
    fn a_frame_of_the_stack_with_a_partial_sum_is_sent_for_the_device_to_sum() {
        let mut r = rig_llq(1500);
        r.step();
        let n = r.lane.tx_supply.pop().expect("a buffer") as u16;
        let mut part = tcp_part(22, 40000, 0x12);
        part[12] = 0x60;
        part.extend([0u8; 4]);
        let f = ip_frame(ME, PEER, 6, &part);
        r.buffer(n)[HDR_LEN..HDR_LEN + f.len()].copy_from_slice(&f);
        assert!(r.lane.tx_sub.push(pack_frame(n, f.len() as u16, true)));
        r.step();
        assert_eq!(r.model.sent_frames().last().unwrap(), &f);
        let descs = r.model.0.borrow().llq_descs.clone();
        let (meta, first) = (descs[0][0], descs[0][1]);
        assert_eq!(meta[2], 20 | 14 << 8 | 6 << 16);
        assert_eq!(first[1] >> 8 & 0x1F, 12, "TCP");
        assert_ne!(first[1] & 1 << 14, 0, "the device sums the segment");
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    #[test]
    fn the_entry_with_a_sum_asks_the_device_for_the_sum_of_the_segment() {
        let mut r = rig_llq(1500);
        let f = seg(2, 600);
        r.send(2, &f, sw::TX_SUM);
        r.step();
        let sent = r.model.sent_frames().last().unwrap().clone();
        // The segment carries the sum of its pseudo-header, the rest as it was.
        let want = {
            let mut w = f.clone();
            let tcp_len = (f.len() - 34) as u32;
            let word = |at: usize| u32::from(f[at]) << 8 | u32::from(f[at + 1]);
            let mut sum = word(26) + word(28) + word(30) + word(32) + 6 + tcp_len;
            sum = (sum & 0xFFFF) + (sum >> 16);
            sum = (sum & 0xFFFF) + (sum >> 16);
            w[50..52].copy_from_slice(&(sum as u16).to_be_bytes());
            w
        };
        assert_eq!(sent, want);
        let descs = r.model.0.borrow().llq_descs.clone();
        let (meta, first) = (descs[0][0], descs[0][1]);
        assert_eq!(meta[2], 20 | 14 << 8 | 5 << 16);
        assert_eq!(first[1] >> 8 & 0x1F, 12, "TCP");
        assert_ne!(first[1] & 1 << 14, 0, "the device sums the segment");
        assert_eq!(
            first[1] & 1 << 13,
            0,
            "the header's own sum is the consumer's"
        );
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    /// A short segment the consumer padded to the shortest Ethernet frame (a SYN-ACK of 58 bytes
    /// in 60): the sum of its pseudo-header counts the bytes of the IP packet only, and the
    /// padding does not go out. The first run on a c6g.medium stalled on these (the client
    /// dropped the SYN-ACK). Fails under `break-sum-uses-frame-len`.
    #[test]
    fn a_padded_segment_with_a_sum_goes_out_trimmed_with_the_sum_of_its_ip_packet() {
        for (llq, zc) in [(true, false), (true, true)] {
            let mut r = rig_mode(1500, llq, zc, true);
            let f = seg(2, 4);
            assert_eq!(f.len(), 58);
            let mut padded = f.clone();
            padded.extend([0u8; 2]);
            r.send(2, &padded, sw::TX_SUM);
            r.step();
            let sent = r.model.sent_frames().last().unwrap().clone();
            assert_eq!(sent.len(), 58, "the padding stays: {zc}");
            let word = |at: usize| u32::from(f[at]) << 8 | u32::from(f[at + 1]);
            let mut sum = word(26) + word(28) + word(30) + word(32) + 6 + (58 - 34) as u32;
            sum = (sum & 0xFFFF) + (sum >> 16);
            sum = (sum & 0xFFFF) + (sum >> 16);
            assert_eq!(sent[50..52], (sum as u16).to_be_bytes(), "zc {zc}");
            assert_eq!(r.model.violations(), Vec::<String>::new());
        }
    }

    #[test]
    fn a_sum_without_the_queue_in_the_device_is_refused_as_before() {
        let mut r = rig();
        r.send(2, &seg(2, 600), sw::TX_SUM);
        r.step();
        assert_eq!(r.routed.tables.refused[Reason::Sum as usize], 1);
    }

    #[test]
    fn a_frame_that_is_no_tcp_or_udp_goes_by_the_copy_after_the_frames_before_it() {
        let mut r = rig_llq(1500);
        let f = seg(2, 300);
        r.send(2, &f, sw::TX_FLAGS);
        // An ARP request from the consumer's own addresses: no zero-copy header.
        let mut arp = vec![0u8; 42];
        arp[..6].fill(0xFF);
        arp[6..12].copy_from_slice(&ME.0);
        arp[12..14].copy_from_slice(&[8, 6]);
        arp[14..22].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
        arp[22..28].copy_from_slice(&ME.0);
        arp[28..32].copy_from_slice(&ME.1);
        arp[38..42].copy_from_slice(&PEER.1);
        r.send(2, &arp, sw::TX_FLAGS);
        for _ in 0..4 {
            r.step();
        }
        let sent = r.model.sent_frames();
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert_eq!(sent[0], f, "the frame of cells first");
        assert_eq!(sent[1], arp);
        assert_eq!(tx_tail(&r, 2), 2);
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    /// The pair goes down (an odd epoch) while the device holds frames of a consumer's cells:
    /// the device has not stopped, the entries stay the device's; they are free once the new
    /// pair is there (an even epoch). Fails under `break-zc-reset-early`.
    #[test]
    fn a_reset_frees_the_entries_the_device_held_only_when_the_new_pair_is_there() {
        let mut r = rig_llq(1500);
        r.model.set(|s| s.lose_tx_completions = true);
        r.send(2, &seg(2, 400), sw::TX_FLAGS);
        r.step();
        let in_flight = |r: &Rig| {
            r.routed.tables.consumers[2]
                .as_ref()
                .unwrap()
                .ring
                .zc_in_flight()
        };
        assert_eq!(in_flight(&r), 1);
        r.wire.sync(3, ena::io::Info::default());
        r.step();
        assert_eq!(in_flight(&r), 1, "the device is not stopped yet");
        assert_eq!(tx_tail(&r, 2), 0);
        r.wire.sync(4, r._ena.io_info().expect("up"));
        r.step();
        assert_eq!(in_flight(&r), 0);
        assert_eq!(tx_tail(&r, 2), 1);
    }

    /// The completion of a copied frame of a consumer frees no entry of its frames the device
    /// reads from the cells: ten copied frames go ahead of eight of cells, and the first
    /// reclaim (16 completions at most) ends inside the cells' frames. Fails under
    /// `break-zc-complete-any`.
    #[test]
    fn the_completion_of_a_copied_frame_does_not_free_a_frame_of_cells() {
        let mut r = rig_llq(1500);
        r.model.set(|s| s.lose_tx_completions = true);
        let mut arp = vec![0u8; 42];
        arp[..6].fill(0xFF);
        arp[6..12].copy_from_slice(&ME.0);
        arp[12..14].copy_from_slice(&[8, 6]);
        arp[14..22].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
        arp[22..28].copy_from_slice(&ME.0);
        arp[28..32].copy_from_slice(&ME.1);
        arp[38..42].copy_from_slice(&PEER.1);
        for _ in 0..10 {
            r.send(2, &arp, sw::TX_FLAGS);
        }
        for _ in 0..8 {
            r.send(2, &seg(2, 800), sw::TX_FLAGS);
        }
        for _ in 0..6 {
            r.step();
        }
        assert_eq!(r.model.sent_frames().len(), 18);
        let in_flight = |r: &Rig| {
            r.routed.tables.consumers[2]
                .as_ref()
                .unwrap()
                .ring
                .zc_in_flight()
        };
        assert_eq!(in_flight(&r), 8);
        r.model.set(|s| s.lose_tx_completions = false);
        r.model.release_held();
        r.step();
        // The first reclaim took 16 completions: the 10 copied and the first 6 of cells.
        assert_eq!(
            in_flight(&r),
            2,
            "two frames of cells are the device's still"
        );
        assert_eq!(
            tx_tail(&r, 2),
            10 + 6,
            "entries of the copied and of six frames"
        );
        r.step();
        assert_eq!(in_flight(&r), 0);
    }

    /// Frames of cells leave `ZC_RESERVE_LINES` of the queue free: the stack's frame finds room
    /// when the zero-copy frames of consumers fill all they may. Fails under
    /// `break-llq-no-reserve`.
    #[test]
    fn frames_of_cells_leave_lines_of_the_queue_for_the_stack_and_the_copy_path() {
        let mut r = rig_llq(9001);
        r.model.set(|s| s.lose_tx_completions = true);
        // Large frames of cells, two lines each, from the three consumers, until the queue refuses.
        for round in 0..60 {
            for c in 0..3usize {
                let f = seg(c, 2500);
                let queued =
                    r.rings[c].mem().load(sw::TX_HEAD) - r.rings[c].mem().load(sw::TX_TAIL);
                if queued + 2 <= 64 {
                    r.rings[c].send_big(&f);
                }
            }
            r.step();
            let _ = round;
        }
        let held: u32 = (0..3)
            .map(|c| {
                r.routed.tables.consumers[c]
                    .as_ref()
                    .unwrap()
                    .ring
                    .zc_in_flight() as u32
            })
            .sum();
        assert!(held > 0);
        // A frame of the stack still goes out.
        let n = r.wire.tx_alloc().expect("a buffer");
        r.wire.bytes(n)[HDR_LEN..HDR_LEN + 60].fill(7);
        assert!(
            r.wire.submit(n, 60, STACK as u8),
            "the stack's frame finds room"
        );
    }

    /// A consumer that sends more frames than the old limit of 32 at the device, while the
    /// device completes none of them: the switch takes them all, and no pass follows another
    /// with nothing to take (each would find the frames still in the ring and run again). Fails
    /// under `break-zc-fly-small`.
    #[test]
    fn frames_of_a_consumer_at_the_device_do_not_make_the_switch_run_again_and_again() {
        let mut r = rig_llq(1500);
        // The only consumer: its share of the buffers is the whole pool.
        for c in [0u8, 1] {
            assert!(
                r.commands
                    .to_switch
                    .push(commands::Command::Detach { consumer: c })
            );
            r.step();
            r.step();
        }
        r.model.set(|s| s.lose_tx_completions = true);
        for _ in 0..40 {
            r.send(2, &seg(2, 1000), sw::TX_FLAGS);
        }
        let mut idle_again = 0;
        for _ in 0..12 {
            // The clock moves, so that the period of the consumer has its time.
            for _ in 0..40 {
                nanos();
            }
            let sent = r.model.sent_frames().len();
            let out = r.step();
            assert_eq!(out.more, out.why.any(), "the terms are the reason");
            if out.more && r.model.sent_frames().len() == sent {
                idle_again += 1;
            }
        }
        assert_eq!(
            r.model.sent_frames().len(),
            40,
            "all the frames went to the device"
        );
        assert_eq!(idle_again, 0, "passes that run again and take nothing");
    }

    #[test]
    fn a_frame_that_finds_no_room_at_its_consumer_counts_as_dropped() {
        let mut r = rig();
        r.model
            .inject(&ip_frame(PEER, ME, 6, &tcp_part(40000, 8080, 2)));
        r.step();
        for _ in 0..400 {
            r.model.inject(&data_frame(200, 0x10));
            r.model.advance(MS);
            r.step();
        }
        let full: u32 = r
            .routed
            .tables
            .consumers
            .iter()
            .flatten()
            .map(|x| x.ring.rx_full)
            .sum();
        assert!(full > 0);
        assert_eq!(u64::from(full), r.wire.counts().rx_dropped);
        assert_eq!(r.wire.counts().rx + u64::from(full), 401);
    }

    #[test]
    fn a_frame_refused_by_a_pair_that_is_down_counts_once() {
        let mut r = rig_llq(1500);
        r.model.set(|s| s.lose_tx_completions = true);
        r.wire.sync(3, ena::io::Info::default());
        for _ in 0..4 {
            r.send(2, &seg(2, 1000), sw::TX_FLAGS);
        }
        r.step();
        r.step();
        assert_eq!(r.wire.counts().tx_dropped, 4);
    }
}
