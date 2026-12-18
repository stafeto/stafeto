// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The bounds of one step of the service, the loopback's book and the
//! queues of its sessions. The books of the two rings of the device
//! (Virtio 1.2, 5.1.2: which buffer each token of a queue stands for, and
//! the pool of the buffers for sending) are the library's
//! (`virtio_net::books`), and this module names them for the service.

pub use virtio_net::books::{
    BUFFERS, NET_PAGES, QUEUE_SIZE, RX_BUFFERS, RxBook, TAIL_PAGES, TX_BUFFERS, TxBook, offset,
};

/// The frames a step of receiving takes and the frames a step of sending
/// sends at most (the bound of a step, so that a flood leaves the loop its
/// other work): by the measurement of `net-probe steps`, which prices the frames
/// of the wire at full size beside those of the loopback (p90 ticks: a frame
/// received 7 232 to 8 768 on the wire and 3 008 on the loopback, a frame sent
/// 6 080 and 576; the wire's price differs by up to 1 000 ticks from run to run
/// of one build). Two wire frames received cost more than the budget of the
/// rule (`choose::BUDGET`), so the second frame of a step is taken only while the step is
/// within the soft share (`RX_SOFT_MEASURED`): the step costs at most the share, a frame of
/// the wire (`WIRE_FRAME_TICKS`) and the tail, whatever the price of the frames before it
/// (the rule: `choose::choose`). The features `batch-N` (receiving) and `send-N` (sending) build the other
/// values, for the measurement that chose these.
#[cfg(feature = "batch-16")]
pub const STEP_RX: usize = 16;
#[cfg(all(feature = "batch-8", not(feature = "batch-16")))]
pub const STEP_RX: usize = 8;
#[cfg(all(
    feature = "batch-4",
    not(any(feature = "batch-16", feature = "batch-8"))
))]
pub const STEP_RX: usize = 4;
#[cfg(all(
    feature = "batch-1",
    not(any(feature = "batch-16", feature = "batch-8", feature = "batch-4"))
))]
pub const STEP_RX: usize = 1;
#[cfg(not(any(
    feature = "batch-16",
    feature = "batch-8",
    feature = "batch-4",
    feature = "batch-1"
)))]
pub const STEP_RX: usize = 2;
#[cfg(feature = "send-16")]
pub const STEP_TX: usize = 16;
#[cfg(all(feature = "send-8", not(feature = "send-16")))]
pub const STEP_TX: usize = 8;
#[cfg(all(feature = "send-4", not(any(feature = "send-16", feature = "send-8"))))]
pub const STEP_TX: usize = 4;
#[cfg(all(
    feature = "send-2",
    not(any(feature = "send-16", feature = "send-8", feature = "send-4"))
))]
pub const STEP_TX: usize = 2;
#[cfg(not(any(
    feature = "send-16",
    feature = "send-8",
    feature = "send-4",
    feature = "send-2"
)))]
pub const STEP_TX: usize = 1;
/// The frames the ring of sending holds before its doorbell rings while
/// steps of the service follow.
pub const BELL_TX: u32 = 8;
/// The steps a frame of sending waits at most for its doorbell while steps
/// of the service follow (a run of receiving that brings no answers must not
/// hold a short reply: a step is about 100 us, so 4 steps are under half a
/// millisecond).
pub const BELL_STEPS: u32 = 4;
/// Whether the ring of sending rings its doorbell at the end of a step:
/// `pending` frames went in since the last one, `waited` steps ended since
/// the first of them, and `more` says that another step of the service
/// follows at once. One ring serves the frames of the whole run of steps (a
/// ring is an exit from the guest, far dearer than a frame), and no frame
/// waits more than `BELL_STEPS` steps.
pub const fn tx_bell_due(pending: u32, waited: u32, more: bool) -> bool {
    bell_due(BELL_TX, pending, waited, more)
}

/// `tx_bell_due` for a ring of sending that rings after `limit` frames.
pub const fn bell_due(limit: u32, pending: u32, waited: u32, more: bool) -> bool {
    pending > 0 && (!more || pending >= limit || waited >= BELL_STEPS)
}

/// The longest the bell is held for the calls of programs queued behind the
/// stack's step (`Hold`). A timer set when the hold starts rings it at
/// `HOLD_NS`, wherever the queue
/// stands then (a call that the kernel withdrew or the library refused makes
/// no event of its own). The frame then waits `HOLD_NS`, plus the event in
/// progress when the timer fires (a step is at most 18 369 ticks, about 765 us
/// at 24 MHz), plus the time a level above the stack takes from it (the
/// switch, at most its kernel budget, 400 us of each millisecond): about 1.3 ms in the worst
/// case, 100 us and a few events in the usual one.
pub const HOLD_NS: u64 = 100_000;

/// The doorbell held for the work queued behind the stack's step. A program's
/// call is a request in the service's queue, and the step it asks for is a
/// notification that goes ahead of the calls behind it, so a step ends with
/// calls still queued: the frames of the answers of those calls go out with one
/// bell, when the queue is empty or after `HOLD_NS`, whichever is first.
#[derive(Default)]
pub struct Hold {
    since: Option<u64>,
    /// A timer is set for the deadline of this hold.
    timed: bool,
}

/// What `Hold::decide` tells the service at the end of an event.
#[derive(Debug, PartialEq, Eq)]
pub struct Verdict {
    /// The bell waits (the switch is not woken for the frames).
    pub held: bool,
    /// The timer is to be set for this time.
    pub arm: Option<u64>,
}

impl Hold {
    pub const fn new() -> Hold {
        Hold {
            since: None,
            timed: false,
        }
    }

    /// Frames wait for the bell and `queued` says whether work stands behind
    /// the event that ended just now, at `now`: true while the bell waits.
    /// False rings it (the queue is empty, or the wait reached `HOLD_NS`) and
    /// the next hold starts anew.
    pub fn waits(&mut self, queued: bool, now: u64) -> bool {
        if !queued {
            self.since = None;
            self.timed = false;
            return false;
        }
        let since = *self.since.get_or_insert(now);
        if now.saturating_sub(since) >= HOLD_NS {
            self.since = None;
            self.timed = false;
            return false;
        }
        true
    }

    /// The decision at the end of an event, at `now`. `frames` of the stack
    /// wait for the bell; `own` says the service has steps told to itself
    /// (they come as events); `calls` asks the kernel whether a call of a
    /// program stands in the queue. The bell waits only for calls: with none
    /// queued it rings at once, and a told step is no reason to hold it (the
    /// step is short, and the frame has waited for the event that is ending).
    /// A large answer (`SWITCH_TX / 2` frames) rings at once. A hold with
    /// calls and no told step behind it gets a timer for its deadline, since a
    /// call the kernel withdrew or the library refused makes no event.
    pub fn decide(
        &mut self,
        frames: usize,
        own: bool,
        calls: impl FnOnce() -> bool,
        now: u64,
    ) -> Verdict {
        let queued = frames > 0 && frames < SWITCH_TX / 2 && calls();
        let held = self.waits(queued, now);
        let arm = if held && !own && !self.timed {
            self.timed = true;
            self.deadline()
        } else {
            None
        };
        Verdict { held, arm }
    }

    /// The service's timer fired, or could not be set: no timer is set for
    /// this hold any longer, and the next decision sets one again.
    pub fn timer_gone(&mut self) {
        self.timed = false;
    }

    /// The bell is being held.
    pub const fn on(&self) -> bool {
        self.since.is_some()
    }

    /// When the timer rings a held bell, if one is held.
    pub fn deadline(&self) -> Option<u64> {
        self.since.map(|since| since + HOLD_NS)
    }

    /// The end of an event with a bell that may be held: true when the bell
    /// is to ring now (it was held and the work behind is gone or its time is
    /// up), which is when `kick(false)` is due.
    pub fn release(&mut self, queued: bool, now: u64) -> bool {
        self.on() && !self.waits(queued, now)
    }
}

/// The longest step the service aims at, in ticks under -icount: 10 percent under the bound of
/// 0.9 of term B (18 369). The probes warn above it (`xtask`, `net_probe::STEP_MARGIN`), and the
/// worst-case sums of the step rule of the switch are held to it, so that a small change or the
/// noise of a boot does not take a step past the bound.
pub const STEP_MARGIN: usize = 16_500;

/// The frames the switch thread takes off the queue of receiving in one
/// step, and the frames of sending it puts in the queue (the bound of a
/// step, as `STEP_RX` and `STEP_TX` are for the stack): a frame costs the
/// switch a look at its header and a word in a ring, about 400 ticks under
/// -icount, and the step is bound by 0.9 of term B (18 369).
pub const SWITCH_RX: usize = 8;
pub const SWITCH_TX: usize = 16;
/// The time in ticks a step of receiving may have used when it takes another frame of the wire:
/// past it the frame waits for the next step, which the stack tells itself. The share belongs to
/// the step rule under -icount (the images that count steps, feature `steps`). A frame of the
/// wire costs up to `WIRE_FRAME_TICKS`, so a step that took one has used more than the share and
/// takes no second wire frame, however small the share is (a full-size frame never costs less
/// than 6 000 ticks); the share only decides how many cheap frames (the loopback's, 3 072 at
/// most) may come before a wire frame, and the step then costs at most the share, the frame
/// and the tail. The other images keep the old behaviour on a real clock, where a tick is
/// 41.67 ns and a loaded step runs 3 500 to 9 000 of them: no limit.
pub const RX_SOFT_MEASURED: u64 = 4_700;
pub const RX_SOFT: u64 = if cfg!(feature = "steps") {
    RX_SOFT_MEASURED
} else {
    u64::MAX
};
/// A frame of the wire in a step of receiving (the answer to it, a copy and the sum included)
/// and the rest of any step of the service (the notification, the bell, the tail), in ticks
/// under -icount. The frame is the highest 90th percentile of the wire's price that
/// `net-probe steps` measured in six runs of v0.5.0 and of main (8 768, the echo role).
pub const WIRE_FRAME_TICKS: usize = 8_800;
pub const STEP_TAIL_TICKS: usize = 3_000;
/// A frame of the wire in a step of sending (the buffer, the sum and the copy included), in
/// ticks under -icount: the 90th percentile of `net-probe steps` was 6 080 (ping role) and
/// 5 312 (echo role) in all three runs of probe run 44317789053; 6 500 keeps the spread of
/// builds. A measured p90 above its constant is a warning of `net-probe steps`; it fails only
/// when the step would pass the bound (`choose::Ceilings`).
pub const WIRE_TX_FRAME_TICKS: usize = 6_500;
/// The pass over one group of sockets without its frames (`split::GROUP`): 3 776 in all three
/// runs of probe run 44317789053, kept at 4 000. `TX_FIXED_TICKS` is the rest of a step of
/// sending that is not a group or a frame (`fixed_tx`: 3 392 in the same runs, kept at 3 400; it covers what `tx_step` does before and
/// after `egress`: `step_own`, `follow_address`, `begin_step`, `events`, `addresses`, `ask_neighbours`).
/// The rule of `choose` reads them as the constants of the code, and `net-probe steps` fails
/// when a measured frame passes its constant.
pub const TX_GROUP_TICKS: usize = 4_000;
pub const TX_FIXED_TICKS: usize = 3_400;
/// The price of a frame of the loopback, received and sent, 90th percentile, in ticks
/// (`frame_rx` 3 136 at most in the runs of probe run 44317789053, `frame_tx` 576).
pub const LOOP_RX_FRAME_TICKS: usize = 3_200;
pub const LOOP_TX_FRAME_TICKS: usize = 600;
/// The time in ticks a step of sending may have used when it visits a second group (images
/// that count steps only, as `RX_SOFT`): past it the group waits for the next step. A group
/// that sends a wire frame costs `TX_GROUP_TICKS` and `WIRE_TX_FRAME_TICKS`, so the step costs
/// at most the share, the group, the frame and the fixed part of the step: the margin less
/// those three, 2 600.
pub const TX_SOFT_MEASURED: u64 =
    (STEP_MARGIN - TX_GROUP_TICKS - WIRE_TX_FRAME_TICKS - TX_FIXED_TICKS) as u64 / 100 * 100;
pub const TX_SOFT: u64 = if cfg!(feature = "steps") {
    TX_SOFT_MEASURED
} else {
    u64::MAX
};
/// A SYN that is not the first frame of its step: the stack takes it, the reap of its queue
/// (inside `route`) and smoltcp's answer come after the share is checked. The price is a
/// bound: the loopback frame's 90th percentile (`frame_rx` 3 072 at most in six runs of
/// `net-probe steps`), which includes the answer; no probe isolates the SYN.
pub const SYN_FRAME_TICKS: usize = 3_100;
/// The work a SYN adds to its step in a queue that lacks sockets (`queue::ReapBudget`): at
/// most `REBUILD_MAX` tries, each the release of a closed socket and a fresh one that
/// listens (`REBUILD_TICKS`), and the recycling of a half-open socket (the abort and its
/// rebuild, which takes one of the tries) at most `RECYCLE_TICKS`.
/// `REBUILD_TICKS` is a bound from `posix-net steps` with `POSIX_NET_ONLY=reap-queue` (run
/// 44128405397 on main, kind 65): the step of the SYN that reaps four closed sockets takes
/// 10 320 ticks, which less `SYN_FRAME_TICKS` and `STEP_TAIL_TICKS` leaves 1 055 a try, the
/// release half and the build half together; 1 250 keeps the spread of builds.
pub const REBUILD_TICKS: usize = 1_250;
pub const RECYCLE_TICKS: usize = 1_500;
/// A fresh socket that listens, the build half of a rebuild (the step of waking builds only).
/// Derived from the LISTEN step of `POSIX_NET_ONLY=scm-root`: 12 210 ticks for 16 builds on
/// main (run 44128405397, kind 3) and 5 187 for 4 builds on this branch (run 44128383161):
/// (12 210 - 5 187) / 12 = 585 a build, kept at 600.
pub const BUILD_TICKS: usize = 600;
/// The time a step of receiving may have used when it takes a SYN that is not its first frame
/// (images that count steps only, as `RX_SOFT`): the margin less the SYN's frame, the tries
/// of its reap, the recycling and the tail. A SYN past it waits for the next step and is the
/// first there.
pub const SYN_SOFT_MEASURED: u64 = (STEP_MARGIN
    - SYN_FRAME_TICKS
    - crate::queue::REBUILD_MAX as usize * REBUILD_TICKS
    - RECYCLE_TICKS
    - STEP_TAIL_TICKS) as u64;
pub const SYN_SOFT: u64 = if cfg!(feature = "steps") {
    SYN_SOFT_MEASURED
} else {
    u64::MAX
};
/// The buffers the stack gave back (of receiving, of sending) the switch
/// takes in a step, each.
pub const SWITCH_BACK: usize = 32;
/// The buffers of receiving the stack gives back before it wakes the switch
/// for them alone (with a frame to send or a held doorbell it wakes it anyway).
/// At most `RX_AHEAD`: a switch that stopped for want of room in the lane leaves the
/// rest of a burst in the used ring of the device, the device may have no buffer left
/// and then raises no interrupt, so the stack that drained the lane must wake the
/// switch for the buffers it gives back, whatever it sent.
pub const RX_BACK_LAZY: usize = RX_AHEAD;
const _: () = assert!(RX_BACK_LAZY <= RX_AHEAD);
/// The frames of the wire the switch leaves for the stack at most: more
/// stay in the queue of the device until the stack gave buffers back.
pub const RX_AHEAD: usize = 32;
/// The buffers for sending the switch lends the stack: all 256 while the
/// stack is its only consumer (a pool of fewer ran dry under the flood of
/// `net-curl` where the device sends late, and a reply made in a step of
/// receiving found no buffer).
pub const TX_SHARE: usize = TX_BUFFERS;
/// The buffers of sending the stack may hold (lent, queued by it, in the device's queue on
/// its account) once consumers are attached; the rest of the 256 serves the consumers, who
/// share it by their count (`switch::Switch::consumer_cap`).
pub const STACK_SHARE: usize = 192;
/// The same with large frames (`jumbo 1`): the stack of the service sends frames of 1 500 bytes
/// and has little to send, and the consumers send chains of up to five buffers.
pub const JUMBO_STACK_SHARE: usize = 64;
const _: () = assert!(JUMBO_STACK_SHARE < STACK_SHARE);
/// The frames of the wire the switch routes in a step when consumers are attached, and the
/// frames of consumers it takes in a step: each costs a header parse, a hash and one or two
/// copies of up to 1 514 bytes, about 1 500 ticks under -icount.
pub const SWITCH_ROUTED: usize = 8;
pub const SWITCH_CTX: usize = 8;
/// The parked SYNs a step gives to members that joined.
pub const PARK_GIVE: usize = 2;
// A handoff is a small frame through `route` and a copy of at most 128 bytes (about 900 ticks):
// two of them stay within the frames a step takes whatever its time (`SWITCH_BASE`), and the worst
// step, the base frames of every kind and the tail, still fits the bound.
const _: () = assert!(
    PARK_GIVE <= SWITCH_BASE
        && 3_300 + PARK_GIVE * 900 + SWITCH_BASE * 1_500 + SWITCH_BASE * 1_800 + STEP_TAIL_TICKS
            <= 18_369
);
/// The frames of each kind a step always takes, and the time in clock ticks beyond which it
/// takes no more. Under -icount (the steps probes) a tick is an instruction-scale unit and the
/// soft share holds a step under the bound; on a real clock a step never reaches it.
pub const SWITCH_BASE: usize = 3;
/// A frame whose sum the switch completes in software (a consumer's `TX_SUM` frame on a device
/// without the offload, a received packet the device left partial that is no TCP) costs one pass
/// over up to 1 514 bytes more, about `SUM_TICKS` under -icount, and counts as `SUM_WEIGHT`
/// frames of its kind in the step. It weighs the whole base share, so the frames a step always
/// takes hold at most one heavy frame, and the base cost of the asserts above bounds it: the
/// `taken < SWITCH_BASE` check comes before each frame, and a lighter weight would let two heavy
/// frames into the base share (2 x 3 100 ticks against the 5 400 the asserts count).
pub const SUM_TICKS: usize = 1_300;
pub const SUM_WEIGHT: usize = SWITCH_BASE;
/// A segment of a merged frame costs a copy of up to 1 514 bytes into the scratch, the sum of the
/// IPv4 header and a second copy into the buffer of the stack or the ring of a consumer, about
/// 2 000 ticks under -icount (the sum of the TCP segment is not made: the segment goes with the
/// sum good). It weighs the whole base share, like a frame with a sum made in software
/// (`SUM_WEIGHT`), so the frames a step always takes hold at most one segment, and the step
/// without tables, which has no time check, holds at most `SWITCH_RX` / `CUT_WEIGHT` segments.
pub const CUT_TICKS: usize = 2_000;
pub const CUT_WEIGHT: usize = SWITCH_BASE;
/// A frame for the stack of a device that merges segments is copied out of its chain into a
/// buffer of the pool (`pool`), about `COPY_TICKS` under -icount more than the 210 of a frame
/// taken off the queue, and counts as `STACK_COPY_WEIGHT` frames of the step. Two of them in the
/// base share cost what three frames of the table path do (1 800 each).
pub const COPY_TICKS: usize = 900;
pub const STACK_COPY_WEIGHT: usize = 2;
const _: () = assert!(
    SWITCH_STEP_REST + SWITCH_RX.div_ceil(STACK_COPY_WEIGHT) * (SWITCH_STEP_RX_FRAME + COPY_TICKS)
        <= 18_369
        && SWITCH_BASE.div_ceil(STACK_COPY_WEIGHT) * (1_800 + COPY_TICKS) <= SWITCH_BASE * 1_800
);
/// Takes `weight` frames of the step's share for work a frame brings besides its own pass
/// (`budget` is what the step may still take, `taken` what it has taken).
pub fn charge(budget: &mut usize, taken: &mut usize, weight: usize) {
    *budget = budget.saturating_sub(weight);
    *taken += weight;
}
/// The copies of an ARP reply for the instances `first` to `instances - 1`: `copy(k)` makes the
/// copy for instance `k` (Some(true) made, Some(false) none for that one, None no buffer left:
/// the rest get none), and each copy made is charged to the step (`STACK_COPY_WEIGHT` frames).
/// The loop of `switch::arp_copies`, kept here so that a test sees the charge.
pub fn for_each_arp_copy(
    first: usize,
    instances: usize,
    budget: &mut usize,
    taken: &mut usize,
    mut copy: impl FnMut(usize) -> Option<bool>,
) {
    for k in first..instances {
        match copy(k) {
            Some(true) => charge(budget, taken, STACK_COPY_WEIGHT),
            Some(false) => {}
            None => return,
        }
    }
}

/// An ARP reply goes to every instance: the others get a copy of it in a buffer of sending,
/// each of `STACK_COPY_WEIGHT` frames of the step (it is a copy of the frame and an offer to
/// the lane, with no frame taken off the queue). A frame that is begun is copied to all the
/// instances (a neighbour that misses a reply asks again, and the lanes must not differ), so a
/// step that starts its last frame with a share left can go over by one frame's copies.
/// `arp_copies_in_step(n)` is what a step of the tables path makes at most with `n` instances
/// when every frame of the wire is an ARP reply: each frame costs its own pop and `n - 1`
/// copies, and only the last one is cut short by the share.
pub const fn arp_copies_in_step(instances: usize) -> usize {
    let copies = instances.saturating_sub(1);
    let per_frame = 1 + STACK_COPY_WEIGHT * copies;
    SWITCH_ROUTED.div_ceil(per_frame) * copies
}
/// The most copies of ARP replies a step makes, whatever the number of instances.
pub const ARP_COPIES_STEP: usize = arp_copies_in_step(crate::switchlogic::tables::MAX_INSTANCES);
const _: () = assert!(
    arp_copies_in_step(2) <= ARP_COPIES_STEP
        && arp_copies_in_step(3) <= ARP_COPIES_STEP
        && SWITCH_STEP_REST + SWITCH_ROUTED * SWITCH_STEP_RX_FRAME + ARP_COPIES_STEP * COPY_TICKS
            <= 18_369
);
const _: () = assert!(
    SWITCH_BASE.div_ceil(CUT_WEIGHT) * CUT_TICKS <= SWITCH_BASE * 1_500
        && SWITCH_RX.div_ceil(CUT_WEIGHT) * CUT_TICKS <= 6_000
);
const _: () = assert!(
    SWITCH_BASE.div_ceil(SUM_WEIGHT) * (1_800 + SUM_TICKS) <= SWITCH_BASE * 1_800
        && SWITCH_BASE.div_ceil(SUM_WEIGHT) * (1_500 + SUM_TICKS) <= SWITCH_BASE * 1_500
);
/// A large frame (one that does not fit a buffer of sending, `ena::io::PIECE_LEN`; only on an
/// interface whose MTU is above 1 500) is copied twice by the switch, out of the consumer's cells
/// into its scratch and from there into the buffers of the device, or from the buffers of the
/// device into the scratch and from there into the cells of its consumer: up to 9 015 bytes each
/// time, about 0.6 ticks a byte under -icount (the figure of `COPY_TICKS`: 900 for 1 514 bytes),
/// 10 800 ticks for the two, and 1 800 for the header work: `BIG_TICKS`. It weighs the whole
/// base share like a heavy frame (`SUM_WEIGHT`), so the frames a step always takes hold at most
/// one of them, and the step that takes it ends after it (its time is past the soft share, which
/// is 5 600 ticks under -icount). The estimate is for the images that count steps, which have
/// no large frames (QEMU's Virtio device has an MTU of 1 500); a real clock runs the same copies
/// in about two microseconds (`docs/levels.md`).
pub const BIG_TICKS: usize = 12_600;
pub const BIG_WEIGHT: usize = SWITCH_BASE;
const _: () = assert!(BIG_WEIGHT == SWITCH_BASE && BIG_TICKS == 2 * 5_400 + 1_800);
/// A chunk of a frame of the segmentation offload is a copy of `CHUNK` (4 096) bytes out of the
/// consumer's cells into the device's buffers, about 2 460 ticks under -icount, and the
/// bookkeeping of the chunk: `TSO_TICKS`. The taking of the chain (nine allocations and the
/// headers in the first buffer, about 1 200 ticks) and its queueing (nine descriptors and nine
/// owners, about 1 300) are items of their own, `TSO_SMALL_TICKS` at most, and weigh one frame
/// each (the base share counts 1 800 for a frame of a consumer). A chunk weighs the whole base share like a heavy frame
/// (`SUM_WEIGHT`), so the frames a step always takes hold at most one chunk, and the worst step
/// is the soft share, one chunk past it, the base frames of the wire and the tail: 16 200 ticks
/// against the margin (`STEP_MARGIN`).
pub const TSO_TICKS: usize = 3_100;
pub const TSO_SMALL_TICKS: usize = 1_300;
pub const TSO_WEIGHT: usize = SWITCH_BASE;
/// The soft share of the step of the switch: the frames past `SWITCH_BASE` wait for the next
/// step once the step has used it. 5 600 ticks hold the step under the margin under -icount
/// (`SOFT_MEASURED`, the images that count steps); the other images keep the 7 000 the share
/// had, since a tick of a real clock is 41.67 ns and a loaded step of TSO runs 3 500 to 9 000.
pub const SOFT_MEASURED: u64 = 5_600;
pub const SWITCH_SOFT: u64 = if cfg!(feature = "steps") {
    SOFT_MEASURED
} else {
    7_000
};
const _: () = assert!(
    TSO_SMALL_TICKS <= 1_800 && SWITCH_BASE.div_ceil(TSO_WEIGHT) * TSO_TICKS <= SWITCH_BASE * 1_800
);
/// The least time between two steps of the sweep of the flow table, in nanoseconds, and the
/// period of its timer when the line is quiet.
pub const SWEEP_EVERY_NS: u64 = 1_000_000;
/// The period of the passes of the ENA switch while it polls (the interrupt of the pair closed
/// while a consumer runs): the passes come from the timer, from a consumer that is about to sleep,
/// and from the stack, and a frame waits for the next at most this long. The response time of
/// every consumer and of the stack at the vector's mask is this period and a step (`docs/levels.md`).
pub const BATCH_PERIOD_NS: u64 = 250_000;
/// Passes in a row that move no frame before the switch stops polling and opens the interrupt
/// again (a consumer that runs and has nothing to do, or waits for something else).
pub const BATCH_QUIET: u8 = 2;
pub const SWEEP_IDLE_NS: u64 = 100_000_000;
/// A step of the sweep of the flow table (128 places, up to 32 removals) costs up to 7 200 ticks
/// under -icount. The switch makes it at the end of a step that is inside the soft share
/// (`SWEEP_SOFT`, the share of the image: `SWITCH_SOFT`), so the worst step with a sweep in the
/// images that count steps is the share, the sweep and a tail of 1 500.
/// A sweep that is overdue (`SWEEP_OVERDUE_NS` since the last) is made in pieces of
/// `SWEEP_PIECE` places (up to `SWEEP_PIECE_TICKS`) at the start of the step, which counts
/// toward the soft share, so that sustained load cannot keep the sweep off for good.
pub const SWEEP_TICKS: usize = 7_200;
pub const SWEEP_SOFT: u64 = SWITCH_SOFT;
pub const SWEEP_OVERDUE_NS: u64 = 10 * SWEEP_EVERY_NS;
pub const SWEEP_PIECE: usize = 32;
pub const SWEEP_PIECE_TICKS: usize = 1_800;
/// Whether the sweep of a whole step goes at the end of a step, `since` nanoseconds after the
/// last one, the step being over its soft share or not.
pub const fn sweep_at_end(since: u64, over_soft: bool) -> bool {
    since >= SWEEP_EVERY_NS && !over_soft
}
/// Whether a piece of the sweep goes at the start of the step.
pub const fn sweep_piece_due(since: u64) -> bool {
    since >= SWEEP_OVERDUE_NS
}
/// The map of a buffer of a session (`cells::Net::map_waiting`): the call of the kernel for 64
/// pages and the rest of the step (the notification and the bookkeeping), in ticks under
/// -icount. The call grows by about 9 ticks for each mapping the service has.
pub const MAP_CALL_TICKS: usize = 12_000;
pub const MAP_STEP_TICKS: usize = 2_500;
/// The worst step of each part of the service by the sums of the step rule, in ticks: the
/// switch with a chunk of the offload past the soft share (a piece of the sweep at the start of
/// the step counts toward the share, so this sum covers it), the switch with its sweep, the stack
/// receiving, the stack taking a SYN into a queue that lacks sockets, the step of a map, and the
/// stack sending with a second group.
pub const WORST_STEPS: [usize; 7] = [
    SOFT_MEASURED as usize + TSO_TICKS + SWITCH_BASE * 1_500 + STEP_TAIL_TICKS,
    SOFT_MEASURED as usize + SWEEP_TICKS + 1_500,
    RX_SOFT_MEASURED as usize + WIRE_FRAME_TICKS + STEP_TAIL_TICKS,
    SYN_SOFT_MEASURED as usize
        + SYN_FRAME_TICKS
        + crate::queue::REBUILD_MAX as usize * REBUILD_TICKS
        + RECYCLE_TICKS
        + STEP_TAIL_TICKS,
    // The step of waking that builds the missing sockets of a queue: the tail covers its fixed
    // part (the step of waking after the time limits measured 2 947), then the builds.
    STEP_TAIL_TICKS + crate::queue::REBUILD_MAX as usize * BUILD_TICKS,
    MAP_CALL_TICKS + MAP_STEP_TICKS,
    // The stack sending: a second group visited within the share, which sends a wire frame
    // (one frame: `STEP_TX` is 1 in the images that count steps, asserted below).
    TX_SOFT_MEASURED as usize + TX_GROUP_TICKS + WIRE_TX_FRAME_TICKS + TX_FIXED_TICKS,
];
const _: () = assert!(!cfg!(feature = "steps") || STEP_TX == 1);
const _: () = {
    let mut i = 0;
    while i < WORST_STEPS.len() {
        assert!(WORST_STEPS[i] <= STEP_MARGIN);
        i += 1;
    }
};
/// One step of the switch at its bound of 18 369 ticks of 41.67 ns, rounded up.
pub const SWITCH_STEP_BOUND_NS: u64 = 770_000;
/// The CPU the switch thread leaves to the levels below it, two parts.
///
/// The kernel's time budget of the thread (init's table, `NETD_BUDGETS`; `budgets.rs`): the
/// thread runs at its own level for 400 us of each millisecond and at level 1 for the rest, so
/// whatever the wire and the consumers send, the levels below the service keep what the budgets
/// of the service, the other services (1 ms of 10) and the trusted work leave of CPU 0 (at
/// least 25 % in a window of 10 ms), and init's watchdog finds the
/// stack and the entropy service alive (stafeto-design#653, #655). The service has no pause or
/// clock of its own for this.
///
/// The share of the consumers (`Period`): the thread spends at most its share of each
/// `CONSUMER_PERIOD_NS` on the entries of the consumers' TX rings (the time it measures around
/// each entry, all consumers together); the rest waits for the end of the period. The wire's
/// frames are not under it and stay at the high level. The kernel does not know the consumers,
/// so the share stays in the switch. It is set below the kernel budget of the thread
/// (`levels::consumer_share_ns`: the budget less 150 us for the wire, 250 us of 400 us), so that
/// a flood of the consumers ends the period's entries before the kernel's budget is gone and the
/// wire's frames of the same millisecond still find the thread at its own level. The time is
/// counted by the wall around each entry: with only `init`, the console driver and the
/// interrupts above the switch it is never less than the thread's own time. A count of entries
/// would not do: a refused entry costs about 0.1 us and a frame sent about 1.5 us.
pub const CONSUMER_PERIOD_NS: u64 = 1_000_000;
/// The share of a thread with no kernel budget (and of the tests): the 800 us the switch had
/// before the share followed its budget.
pub const CONSUMER_SHARE_DEFAULT_NS: u64 = 800_000;

/// The share of the consumers for a switch thread whose kernel budget is `budget_c_ns`
/// (`levels::consumer_share_ns`). The deliberate break `break-consumer-share-over-budget` gives
/// the old 800 us at any budget, which is more than the budget of the thread.
pub fn consumer_share(budget_c_ns: Option<u64>) -> u64 {
    if cfg!(feature = "break-consumer-share-over-budget") {
        CONSUMER_SHARE_DEFAULT_NS
    } else {
        levels::consumer_share_ns(budget_c_ns)
    }
}

/// The time spent on the consumers' entries in the present period of `CONSUMER_PERIOD_NS`. The
/// consumers share it as the steps take their entries, one from each in turn, so a consumer with
/// many entries cannot shut out the others.
#[derive(Clone, Copy, Debug)]
pub struct Period {
    began: u64,
    spent: u64,
    share: u64,
    /// All the time spent on entries since the start, for the measurement of the overload.
    total: u64,
}

impl Period {
    pub const fn new() -> Period {
        Period::with_share(CONSUMER_SHARE_DEFAULT_NS)
    }

    /// A period whose consumers may spend `share` ns of it.
    pub const fn with_share(share: u64) -> Period {
        Period {
            began: 0,
            spent: 0,
            share,
            total: 0,
        }
    }

    /// All the time spent on the consumers' entries since the start, nanoseconds.
    pub const fn total(&self) -> u64 {
        self.total
    }

    /// The share of the consumers in each period.
    pub const fn share(&self) -> u64 {
        self.share
    }

    /// A new period begins when the present one has lasted its time. The periods lie on a
    /// fixed grid (`began` moves by whole periods), so a late step does not stretch a window and
    /// the consumers cannot take 1.6 ms of time in 1 ms.
    pub fn refresh(&mut self, now: u64) {
        let late = now.wrapping_sub(self.began);
        if late >= CONSUMER_PERIOD_NS {
            self.began = self
                .began
                .wrapping_add(late / CONSUMER_PERIOD_NS * CONSUMER_PERIOD_NS);
            self.spent = 0;
        }
    }

    /// The time left of the present period at `now`.
    pub fn remaining(&self, now: u64) -> u64 {
        CONSUMER_PERIOD_NS.saturating_sub(now.wrapping_sub(self.began))
    }

    /// Whether the consumers have time left in this period.
    pub fn left(&self) -> bool {
        self.spent < self.share
    }

    /// `ns` went on an entry of a consumer.
    pub fn spend(&mut self, ns: u64) {
        self.spent = self.spent.saturating_add(ns);
        self.total = self.total.wrapping_add(ns);
    }
}

impl Default for Period {
    fn default() -> Period {
        Period::new()
    }
}

/// What the loop of steps of the switch thread needs of the switch (and of a model of it in the
/// tests): `drive` is the loop the thread runs.
pub trait Stepper {
    /// One step; true when another follows at once.
    fn step(&mut self, interrupt: bool) -> bool;
}

/// Steps while they follow one another. The thread's run is not cut here: its time budget in
/// the kernel (`NETD_BUDGETS`) leaves the levels below it their share.
pub fn drive<S: Stepper>(s: &mut S, mut interrupt: bool) {
    loop {
        let more = s.step(interrupt);
        interrupt = false;
        if !more {
            break;
        }
    }
}

/// The frames the switch collects before its doorbell rings while the stack
/// follows with steps (the stack's own queue rang after `BELL_TX`).
pub const SWITCH_BELL: u32 = 32;
const _: () = assert!(TX_SHARE <= TX_BUFFERS && RX_AHEAD <= RX_BUFFERS && SWITCH_RX <= RX_AHEAD);
/// The longest step of the switch under -icount as its parts bound it: the
/// rest of the step (the interrupt status, up to `SWITCH_TX` frames put in the
/// queue, `RECLAIM_STEP` buffers taken back, up to `SWITCH_BACK` buffers of
/// each kind given back, the doorbells) about 9 400 ticks as a worst case,
/// and a frame of the wire taken off the queue about 210. Measured: 3 300
/// ticks the longest in `posix-net steps` and `net-curl steps` (the rest
/// before the cap of `SWITCH_BACK` reached 11 063). A step of the switch is
/// no longer than the longest step of the stack (12 521, `RECLAIM_STEP`
/// above) and so well under the bound of 18 369.
pub const SWITCH_STEP_REST: usize = 9_400;
pub const SWITCH_STEP_RX_FRAME: usize = 210;
const _: () = assert!(SWITCH_STEP_REST + SWITCH_RX * SWITCH_STEP_RX_FRAME <= 12_521);
/// With consumers the step takes `SWITCH_BASE` frames of each kind whatever the time (about
/// 1 500 and 1 800 ticks each), more only while it has used less than `SWITCH_SOFT` ticks,
/// and then the sweep of a few places and some commands (about 3 000) on the measured rest of
/// 3 300. The worst case is the soft share, one more frame, the base frames of the second
/// kind and the tail.
const _: () = assert!(
    SOFT_MEASURED as usize + 1_800 + SWITCH_BASE * 1_500 + STEP_TAIL_TICKS <= STEP_MARGIN
        && 3_300 + SWITCH_BASE * 1_500 + SWITCH_BASE * 1_800 + STEP_TAIL_TICKS <= 18_369
);

/// The end of a run of steps for the interrupts of receiving: while steps
/// follow (`continued`) the device is asked for none; at the end it is asked
/// for them (`set(true)` includes the full barrier) and the queue is looked
/// at once more, since a frame that came in between brings no interrupt
/// (Virtio 1.2, 2.7.14); a frame found continues the run. Whether the run
/// continues.
pub fn settle_interrupts(
    continued: bool,
    mut tell: impl FnMut() -> bool,
    mut set: impl FnMut(bool),
    mut can_pop: impl FnMut() -> bool,
) -> bool {
    set(!continued);
    if !continued && can_pop() {
        let continued = tell();
        set(!continued);
        return continued;
    }
    continued
}

/// The sent buffers a step takes back from the ring of sending at most
/// (stafeto-design#635). Each costs 129 ticks under -icount; a device that
/// sends the whole queue at once (QEMU's bottom half run late on a busy
/// host) returned about 250 of them to one step of receiving, which took
/// 44 215 ticks against the bound of 18 369. Sixteen cost about 2 100 ticks
/// and are more than any step sends (`STEP_RX`, `STEP_TX`), so the pool does
/// not run dry: the rest come back in the next steps.
pub const RECLAIM_STEP: usize = 16;
// A step takes back more than it may send, and the taking back fits the
// bound beside the longest step of receiving of `net-curl steps` (12 521).
const _: () = assert!(RECLAIM_STEP >= STEP_RX && RECLAIM_STEP >= STEP_TX);
const _: () = assert!(12_521 + RECLAIM_STEP * 129 < 18_369);

/// The frames the loopback keeps for the next reception: two steps of
/// sending, or of the answers to receiving.
pub const LOOP_FRAMES: usize = 2 * if STEP_TX > STEP_RX { STEP_TX } else { STEP_RX };
/// The groups of sockets the pass of sending visits in one step, by the
/// measurement of stage P4a-1 (see STEP_RX). The features
/// `egress-1` and `egress-4` build the other values, for the measurement.
#[cfg(feature = "egress-1")]
pub const EGRESS_GROUPS: usize = 1;
#[cfg(all(feature = "egress-4", not(feature = "egress-1")))]
pub const EGRESS_GROUPS: usize = 4;
#[cfg(not(any(feature = "egress-1", feature = "egress-4")))]
pub const EGRESS_GROUPS: usize = 2;
/// The bytes one request with a cell of the shared buffer (SEND or RECV with
/// `BUF`) copies at most: by the measurement of stage P4b-1, the largest of
/// 16, 8 and 4 KiB whose steps stay within the budget of a step
/// (`netd::choose::portion`): at 16 KiB the longest SEND took 7 110 ticks
/// and the longest RECV 7 054, the copy of a cell 3 584 (p90). The features
/// `portion-16`, `portion-8` and `portion-4` build each, for the measurement.
#[cfg(feature = "portion-16")]
pub const BUFFER_PORTION: usize = 16 * 1024;
#[cfg(all(feature = "portion-8", not(feature = "portion-16")))]
pub const BUFFER_PORTION: usize = 8 * 1024;
#[cfg(all(
    feature = "portion-4",
    not(any(feature = "portion-16", feature = "portion-8"))
))]
pub const BUFFER_PORTION: usize = 4 * 1024;
#[cfg(not(any(feature = "portion-16", feature = "portion-8", feature = "portion-4")))]
pub const BUFFER_PORTION: usize = 16 * 1024;
/// The operations of one session that an ABANDON, or a step of departure,
/// lets go of at most: each costs the place it waits on and its handle's close,
/// so 16 at once came to 83 percent of the bound (reports/2026-11-04-net-p1b).
pub const ABANDON_PORTION: usize = 4;

/// Lets go of operations by `one`, which frees the next of the session's and
/// says whether it had one, up to `ABANDON_PORTION` of them; how many went,
/// and whether the session has more (the caller asks again).
pub fn abandon_portion(mut one: impl FnMut() -> bool) -> (usize, bool) {
    let mut gone = 0;
    while gone < ABANDON_PORTION {
        if !one() {
            return (gone, false);
        }
        gone += 1;
    }
    // A full portion: the next ask finds out whether there is more.
    (gone, true)
}

/// The operations of one session that wait at most (rt's LONG_SESSION_MAX).
pub const SESSION_OPS: usize = 16;
/// The notifications to clients and the checks of readiness the step of
/// waking does at most (the pipe service wakes eight at most).
pub const WAKE_TELLS: usize = 8;
pub const WAKE_CHECKS: usize = 32;

/// The frames the loopback keeps (spec 6, 3.3): the stack's frames to its
/// own address wait here for the next reception. The frames themselves lie in
/// a table of the service; this is the book of its places. A frame is
/// pushed at `head`, read at `read`, and its place is the reader's until
/// `done`: the stack builds replies to a frame while it holds it.
pub struct LoopBook {
    head: usize,
    read: usize,
    done: usize,
}

impl LoopBook {
    pub const fn new() -> LoopBook {
        LoopBook {
            head: 0,
            read: 0,
            done: 0,
        }
    }

    /// The place for a new frame, None when all LOOP_FRAMES are taken.
    pub fn push(&mut self) -> Option<usize> {
        if self.head - self.done >= LOOP_FRAMES {
            return None;
        }
        let place = self.head % LOOP_FRAMES;
        self.head += 1;
        Some(place)
    }

    /// The place of the oldest frame not read.
    pub fn pop(&mut self) -> Option<usize> {
        if self.read == self.head {
            return None;
        }
        let place = self.read % LOOP_FRAMES;
        self.read += 1;
        Some(place)
    }

    /// The oldest frame read is done with, its place is free: the place.
    pub fn done(&mut self) -> Option<usize> {
        if self.done < self.read {
            let place = self.done % LOOP_FRAMES;
            self.done += 1;
            Some(place)
        } else {
            None
        }
    }

    /// The frames waiting to be read.
    pub fn waiting(&self) -> usize {
        self.head - self.read
    }

    /// The places taken: the frames waiting and the one being read.
    pub fn used(&self) -> usize {
        self.head - self.done
    }

    /// Whether a frame of sending may be built: two places stay free, one
    /// for it and one for the stack's answer to the frame being read, so that
    /// no frame of the loop is lost for want of a place (a lost segment of TCP
    /// costs the retransmission timer, a second at least).
    pub fn room_to_send(&self) -> bool {
        self.used() + 2 <= LOOP_FRAMES
    }
}

impl Default for LoopBook {
    fn default() -> LoopBook {
        LoopBook::new()
    }
}

/// The streams no session holds, oldest first: the place and the time they
/// were let go of. A stream can leave the table from the middle (a close, an
/// eviction), so an entry may be stale; `live` says whether an entry still is
/// the stream let go of at that time. The queue never has more entries than
/// `N`, and a full one drops its stale entries before it drops anything.
pub struct OrphanQueue<const N: usize> {
    entries: [(u16, u64); N],
    head: usize,
    len: usize,
}

impl<const N: usize> OrphanQueue<N> {
    pub const fn new() -> Self {
        OrphanQueue {
            entries: [(0, 0); N],
            head: 0,
            len: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn len(&self) -> usize {
        self.len
    }

    /// The entry `k` places from the head, if any.
    pub fn get(&self, k: usize) -> Option<(usize, u64)> {
        (k < self.len).then(|| {
            let (place, at) = self.entries[(self.head + k) % N];
            (usize::from(place), at)
        })
    }

    /// Adds a stream. A full queue first drops its stale entries (there are
    /// some: the live streams are at most N, and one is being added, so at
    /// least one place of the queue is stale or the table has no room for the
    /// stream).
    pub fn push(&mut self, place: usize, at: u64, live: impl Fn(usize, u64) -> bool) {
        if self.len == N {
            self.compact(&live);
        }
        if self.len == N {
            // Every entry is live: the oldest stays and the new one is
            // refused only when N streams are live, which the table of N
            // places cannot hold together with a new one.
            return;
        }
        let tail = (self.head + self.len) % N;
        self.entries[tail] = (place as u16, at);
        self.len += 1;
    }

    /// Drops the stale entries, keeping the order of the live ones.
    pub fn compact(&mut self, live: &impl Fn(usize, u64) -> bool) {
        let mut kept = 0;
        for k in 0..self.len {
            let (place, at) = self.entries[(self.head + k) % N];
            if live(usize::from(place), at) {
                // The write trails the read, so no entry is written over
                // before it is read.
                self.entries[(self.head + kept) % N] = (place, at);
                kept += 1;
            }
        }
        self.len = kept;
    }

    /// The oldest live stream, dropping the stale entries before it.
    pub fn front(&mut self, live: impl Fn(usize, u64) -> bool) -> Option<(usize, u64)> {
        while self.len > 0 {
            let (place, at) = self.entries[self.head];
            if live(usize::from(place), at) {
                return Some((usize::from(place), at));
            }
            self.pop();
        }
        None
    }

    pub fn pop(&mut self) {
        if self.len > 0 {
            self.head = (self.head + 1) % N;
            self.len -= 1;
        }
    }
}

impl<const N: usize> Default for OrphanQueue<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// The frames of the loopback (spec 6, 3.3): what the stack sends to its own
/// MAC waits here for the next reception. The frame stays in the buffer of
/// sending it was built in (no copy): the ring holds the number of the buffer
/// and the buffer is not in the pool until the stack is done with the frame.
/// Both tokens of a pair reach the ring, so its parts have interior
/// mutability; the book keeps the place of the frame being read apart from the
/// one a reply goes to.
pub struct LoopRing {
    book: core::cell::RefCell<LoopBook>,
    buffers: [core::cell::Cell<u16>; LOOP_FRAMES],
    lengths: [core::cell::Cell<usize>; LOOP_FRAMES],
    /// The buffers the stack is done with, which the pool of sending takes
    /// back at the start of the next reception and of the next use.
    returned: core::cell::RefCell<([u16; LOOP_FRAMES], usize)>,
    /// The frames that found no place.
    dropped: core::cell::Cell<u64>,
    /// The list of returned buffers was full when a frame was done with: a
    /// buffer would be lost, which the service must not go on from.
    overflowed: core::cell::Cell<bool>,
}

impl LoopRing {
    pub fn new() -> LoopRing {
        LoopRing {
            book: core::cell::RefCell::new(LoopBook::new()),
            buffers: core::array::from_fn(|_| core::cell::Cell::new(0)),
            lengths: core::array::from_fn(|_| core::cell::Cell::new(0)),
            returned: core::cell::RefCell::new(([0; LOOP_FRAMES], 0)),
            dropped: core::cell::Cell::new(0),
            overflowed: core::cell::Cell::new(false),
        }
    }

    pub fn waiting(&self) -> usize {
        self.book.borrow().waiting()
    }

    /// Whether the stack may build a frame of sending (`room_to_send`).
    pub fn room_to_send(&self) -> bool {
        self.book.borrow().room_to_send()
    }

    /// The frames that found no place since the start.
    pub fn dropped(&self) -> u64 {
        self.dropped.get()
    }

    /// Keeps the frame of `length` bytes in buffer `n`; false (counted, and
    /// the buffer stays the caller's) when the ring is full.
    pub fn push(&self, n: u16, length: usize) -> bool {
        let Some(place) = self.book.borrow_mut().push() else {
            self.dropped.set(self.dropped.get() + 1);
            return false;
        };
        self.buffers[place].set(n);
        self.lengths[place].set(length);
        true
    }

    /// The oldest frame: its place, its buffer and its length.
    pub fn pop(&self) -> Option<(usize, u16, usize)> {
        let place = self.book.borrow_mut().pop()?;
        Some((place, self.buffers[place].get(), self.lengths[place].get()))
    }

    /// The oldest frame read is done with: its buffer waits to go back to the
    /// pool.
    pub fn done(&self) {
        let Some(place) = self.book.borrow_mut().done() else {
            return;
        };
        let mut returned = self.returned.borrow_mut();
        let at = returned.1;
        // Every `take_returned` runs at the start of a reception, so the list
        // never holds more than the ring does.
        if at < LOOP_FRAMES {
            returned.0[at] = self.buffers[place].get();
            returned.1 += 1;
        } else {
            self.overflowed.set(true);
        }
    }

    /// Whether a buffer was lost for want of room in the list of returned
    /// ones.
    pub fn overflowed(&self) -> bool {
        self.overflowed.get()
    }

    /// A buffer the stack is done with.
    pub fn take_returned(&self) -> Option<u16> {
        let mut returned = self.returned.borrow_mut();
        returned.1 = returned.1.checked_sub(1)?;
        Some(returned.0[returned.1])
    }
}

impl Default for LoopRing {
    fn default() -> LoopRing {
        LoopRing::new()
    }
}

/// The index of the long operation `key` names in a table of `operations`
/// places, None for a key a client made up: the low word 0 (no operation),
/// or past the table.
pub fn op_index(key: u64, operations: usize) -> Option<usize> {
    let index = usize::try_from((key & 0xffff_ffff).checked_sub(1)?).ok()?;
    (index < operations).then_some(index)
}

/// The step the loop does next among those asked for in `bits`: the bit
/// after `last` in the order of `order`, going round, so that a step that asks
/// for itself again cannot keep the others from running (the order of the
/// bits would let receiving starve them). The place in `order` of the bit
/// chosen.
pub fn next_bit(order: &[u64], bits: u64, last: usize) -> Option<usize> {
    (1..=order.len())
        .map(|k| (last + k) % order.len())
        .find(|&i| bits & order[i] != 0)
}

/// What the step of waking may still do: WAKE_TELLS notifications and
/// WAKE_CHECKS checks of readiness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WakeBudget {
    tells: usize,
    checks: usize,
}

impl WakeBudget {
    pub const fn new() -> WakeBudget {
        WakeBudget {
            tells: WAKE_TELLS,
            checks: WAKE_CHECKS,
        }
    }

    /// Spends a check; false when the step has had its share.
    pub fn take_check(&mut self) -> bool {
        self.checks = match self.checks.checked_sub(1) {
            Some(left) => left,
            None => return false,
        };
        true
    }

    /// Spends `n` checks; false (and nothing spent) when the step has not
    /// that many left.
    pub fn take_checks(&mut self, n: usize) -> bool {
        match self.checks.checked_sub(n) {
            Some(left) => {
                self.checks = left;
                true
            }
            None => false,
        }
    }

    /// Spends a notification; false when the step has had its share.
    pub fn take_tell(&mut self) -> bool {
        self.tells = match self.tells.checked_sub(1) {
            Some(left) => left,
            None => return false,
        };
        true
    }
}

impl Default for WakeBudget {
    fn default() -> WakeBudget {
        WakeBudget::new()
    }
}

/// A walk over the marked places of a set, in order from `cursor` to the
/// end, at most `checks` places in a call; the next call resumes at `cursor`,
/// and a call that reaches the end starts the next walk at 0. `next(from)` is
/// the lowest marked place at or after `from`. `visit(place)` returns false
/// to leave the place (and the rest) for the next call. True when the end was
/// reached: the places marked behind the cursor meanwhile ask for a walk of
/// their own.
pub fn walk_round(
    cursor: &mut usize,
    checks: usize,
    next: impl Fn(usize) -> Option<usize>,
    mut visit: impl FnMut(usize) -> bool,
) -> bool {
    let mut left = checks;
    loop {
        let Some(m) = next(*cursor) else {
            *cursor = 0;
            return true;
        };
        if left == 0 || !visit(m) {
            *cursor = m;
            return false;
        }
        left -= 1;
        *cursor = m + 1;
    }
}

/// What one step of the service may still do: receive STEP_RX frames and
/// send STEP_TX (spec 6: a step is bounded so that a burst of frames
/// cannot hold the loop).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    rx: usize,
    tx: usize,
    rx_start: usize,
    tx_start: usize,
}

impl Budget {
    pub const fn new() -> Budget {
        Budget::with(STEP_RX, STEP_TX)
    }

    pub const fn with(rx: usize, tx: usize) -> Budget {
        Budget {
            rx,
            tx,
            rx_start: rx,
            tx_start: tx,
        }
    }

    /// A step of receiving: STEP_RX frames in, and as many of the stack's
    /// answers to them out.
    pub const fn receiving() -> Budget {
        Budget::with(STEP_RX, STEP_RX)
    }

    /// A step of sending: STEP_TX frames out, none in.
    pub const fn sending() -> Budget {
        Budget::with(0, STEP_TX)
    }

    /// Spends one reception; false when the step has had its share.
    pub fn take_rx(&mut self) -> bool {
        self.rx = match self.rx.checked_sub(1) {
            Some(left) => left,
            None => return false,
        };
        true
    }

    /// Spends one send; false when the step has had its share.
    pub fn take_tx(&mut self) -> bool {
        self.tx = match self.tx.checked_sub(1) {
            Some(left) => left,
            None => return false,
        };
        true
    }

    /// Ends the receiving of the step: the frames taken so far stay its
    /// share, and it takes no more.
    pub fn end_rx(&mut self) {
        self.rx_start -= self.rx;
        self.rx = 0;
    }

    pub fn rx_left(&self) -> usize {
        self.rx
    }

    pub fn tx_left(&self) -> usize {
        self.tx
    }

    /// The frames received and sent so far in the step.
    pub fn spent(&self) -> (usize, usize) {
        (self.rx_start - self.rx, self.tx_start - self.tx)
    }
}

impl Default for Budget {
    fn default() -> Budget {
        Budget::new()
    }
}

#[cfg(test)]
mod tests {
    /// The constants of the step rule that hold the longest step of the switch and of the stack
    /// under `STEP_MARGIN` (10 percent under 0.9 of term B): a change to one of them is a change
    /// to the margin, and is made with the measurement of `net-probe steps` and
    /// `fast-probe switch steps` beside it.
    #[test]
    fn the_step_rule_constants_hold_the_margin() {
        assert_eq!(STEP_MARGIN, 16_500);
        assert_eq!(SWITCH_BASE, 3);
        assert_eq!(SOFT_MEASURED, 5_600);
        assert_eq!(RX_SOFT_MEASURED, 4_700);
        assert_eq!((WIRE_FRAME_TICKS, SYN_SOFT_MEASURED), (8_800, 3_900));
        const { assert!(SYN_SOFT_MEASURED < RX_SOFT_MEASURED) };
        assert_eq!(SWEEP_TICKS, 7_200);
        assert_eq!(MAP_CALL_TICKS + MAP_STEP_TICKS, 14_500);
        // The sums of the rule are held to the margin at the constants too (the build fails);
        // here each sum is compared with the margin and with its value.
        assert_eq!(TX_SOFT_MEASURED, 2_600);
        assert_eq!(
            WORST_STEPS,
            [16_200, 14_300, 16_500, 16_500, 5_400, 14_500, 16_500]
        );
        for worst in WORST_STEPS {
            assert!(worst <= STEP_MARGIN, "{worst} over the margin");
        }
        // The images that do not count steps keep the shares of a real clock.
        if !cfg!(feature = "steps") {
            assert_eq!((SWITCH_SOFT, RX_SOFT, TX_SOFT), (7_000, u64::MAX, u64::MAX));
        } else {
            assert_eq!(
                (SWITCH_SOFT, RX_SOFT, TX_SOFT),
                (SOFT_MEASURED, RX_SOFT_MEASURED, TX_SOFT_MEASURED)
            );
        }
        // The sweep at the end of a step follows the share of the image.
        assert_eq!(SWEEP_SOFT, SWITCH_SOFT);
    }

    /// Under a load that keeps every step over its soft share the sweep still goes: a piece
    /// at the start of the step once it is overdue, and the whole table is covered.
    #[test]
    fn sustained_load_cannot_keep_the_sweep_off() {
        let (mut last, mut whole, mut pieces) = (0u64, 0, 0);
        for step in 1..=2_000u64 {
            let now = step * 100_000; // a step every 100 us
            let since = now - last;
            if sweep_piece_due(since) {
                last = now;
                pieces += 1;
            } else if sweep_at_end(since, true) {
                whole += 1;
            }
        }
        assert_eq!(whole, 0, "no whole sweep past the soft share");
        // 200 ms of load: a piece every 10 ms.
        assert_eq!(pieces, 20);
        // Inside the share a whole sweep goes once a millisecond, as before.
        assert!(sweep_at_end(SWEEP_EVERY_NS, false) && !sweep_at_end(SWEEP_EVERY_NS - 1, false));
    }

    use super::*;

    /// A step of the tables path in which every frame of the wire is an ARP reply: the copies
    /// it makes with `instances` instances, through the loop `switch::arp_copies` runs.
    fn arp_flood_copies(instances: usize) -> usize {
        let (mut budget, mut taken, mut copies) = (SWITCH_ROUTED, 0, 0);
        while budget > 0 {
            taken += 1;
            budget -= 1;
            for_each_arp_copy(1, instances, &mut budget, &mut taken, |_| {
                copies += 1;
                Some(true)
            });
        }
        copies
    }

    #[test]
    fn a_stream_of_arp_replies_holds_the_copies_of_a_step_to_the_bound() {
        for n in 2..=crate::switchlogic::tables::MAX_INSTANCES {
            let copies = arp_flood_copies(n);
            assert_eq!(copies, arp_copies_in_step(n), "{n} instances");
            assert!(copies <= ARP_COPIES_STEP);
        }
    }

    #[test]
    fn the_switch_collects_a_bigger_batch_than_the_stack() {
        assert!(!bell_due(SWITCH_BELL, SWITCH_BELL - 1, 0, true));
        assert!(bell_due(SWITCH_BELL, SWITCH_BELL, 0, true));
        assert!(
            bell_due(SWITCH_BELL, 1, 0, false),
            "the end of the run rings"
        );
        assert!(bell_due(SWITCH_BELL, 1, BELL_STEPS, true));
        assert!(!bell_due(SWITCH_BELL, 0, BELL_STEPS, false));
        assert_eq!(
            tx_bell_due(BELL_TX, 0, true),
            bell_due(BELL_TX, BELL_TX, 0, true)
        );
    }

    #[test]
    fn a_run_of_steps_of_sending_rings_once_at_its_end() {
        assert!(!tx_bell_due(0, 0, false), "nothing went in");
        assert!(!tx_bell_due(1, 0, true), "a step follows");
        assert!(!tx_bell_due(BELL_TX - 1, BELL_STEPS - 1, true));
        assert!(
            tx_bell_due(BELL_TX, 0, true),
            "a frame does not wait for ever"
        );
        assert!(tx_bell_due(1, 0, false), "the last step rings what is left");
        assert!(
            tx_bell_due(1, BELL_STEPS, true),
            "one reply under a one-way flow of inbound frames waits at most BELL_STEPS steps"
        );
        assert!(!tx_bell_due(0, BELL_STEPS, true), "nothing to ring");
    }

    /// The bells for `calls` events of the stack, ten microseconds apart, each
    /// of which leaves work queued behind it when `queued` says so.
    fn bells_for(calls: u64, queued: impl Fn(u64) -> bool) -> u64 {
        let mut hold = Hold::new();
        let mut bells = 0;
        for call in 0..calls {
            if !hold.waits(queued(call), call * 10_000) {
                bells += 1;
            }
        }
        bells
    }

    #[test]
    fn the_frames_of_queued_calls_share_a_bell() {
        // Eight calls stand in the queue: the first seven events leave work
        // behind, the eighth empties the queue.
        assert_eq!(bells_for(8, |call| call < 7), 1);
        // Two bursts of four, with the queue empty between them.
        assert_eq!(bells_for(8, |call| call % 4 != 3), 2);
        // Nothing queued: a bell for each frame, as an idle service rings.
        assert_eq!(bells_for(8, |_| false), 8);
    }

    /// A hold that ends with a request nobody handled (the library refused it
    /// or the kernel withdrew the call): no event follows, and only the timer
    /// at `deadline` can ring the bell. `timer` says whether the model has it.
    fn rung_after_a_lost_request(timer: bool) -> Option<u64> {
        let mut hold = Hold::new();
        // A step ends at t = 0 with a call queued behind it: the bell is held.
        assert!(hold.waits(true, 0));
        // The call is withdrawn at t = 10 us: no event, the queue is empty.
        let mut now = 10_000;
        while now <= 4 * HOLD_NS {
            let fired = timer && hold.deadline().is_some_and(|at| now >= at);
            if fired && hold.release(false, now) {
                return Some(now);
            }
            now += 1_000;
        }
        None
    }

    /// Eight calls queue up behind one another, one frame each: events end
    /// with `calls` queued behind them for all but the last.
    #[test]
    fn eight_queued_calls_give_one_kick() {
        let mut hold = Hold::new();
        let mut kicks = 0;
        for call in 0..8u64 {
            let v = hold.decide(1, false, || call < 7, call * 10_000);
            if !v.held {
                kicks += 1;
            }
        }
        assert_eq!(kicks, 1, "one bell for the burst of calls");
    }

    /// A step the service told itself is no reason to hold the bell: with no
    /// call queued the frame rings at once (the old rule held it for the step
    /// and rang a hold later, 169 us at 300 requests a second on S4).
    #[test]
    fn a_step_told_to_itself_does_not_hold_the_bell() {
        let mut hold = Hold::new();
        let v = hold.decide(1, true, || false, 0);
        assert!(
            !v.held,
            "steps told, no call queued: the bell rings at once"
        );
        assert_eq!(v.arm, None);
        assert!(!hold.on());
        // A call queued holds it, with or without a told step; a timer is set
        // only when no step will bring an event.
        let v = hold.decide(1, true, || true, 1_000);
        assert!(v.held);
        assert_eq!(v.arm, None);
        let v = hold.decide(1, false, || true, 2_000);
        assert!(v.held);
        assert_eq!(v.arm, Some(1_000 + HOLD_NS));
        // The queue empties while a step is still told: it rings at once.
        let v = hold.decide(1, true, || false, 20_000);
        assert!(!v.held);
        assert!(!hold.on());
    }

    /// The service's own timer fires inside the hold window, and then the call
    /// that was queued is withdrawn: no event comes, and the bell must ring
    /// within `HOLD_NS` of the start of the hold. `forget` is false when the
    /// timer of the service leaves the hold's timer marked as set.
    fn rung_after_the_stack_timer(forget: bool) -> Option<u64> {
        let mut hold = Hold::new();
        let v = hold.decide(1, false, || true, 0);
        assert!(v.held);
        assert_eq!(v.arm, Some(HOLD_NS));
        // The stack's own timer fires at 50 us and takes the armed one with
        // it; the step that follows asks again, the call still queued.
        let mut timer = None;
        if forget {
            hold.timer_gone();
        }
        let v = hold.decide(1, false, || true, 50_000);
        assert!(v.held);
        timer = v.arm.or(timer);
        // The call is withdrawn: only the timer can ring the bell.
        let at = timer?;
        let v = hold.decide(1, false, || false, at);
        (!v.held).then_some(at)
    }

    #[test]
    fn the_stack_timer_inside_the_window_does_not_strand_a_lost_call() {
        let at = rung_after_the_stack_timer(true).expect("the hold sets its timer again");
        assert!(at <= HOLD_NS, "rang at {at} ns");
        assert_eq!(
            rung_after_the_stack_timer(false),
            None,
            "a timer that stays marked as set is never set again"
        );
    }

    #[test]
    fn a_lost_request_does_not_strand_a_held_bell() {
        let rang = rung_after_a_lost_request(true).expect("the timer rings the bell");
        assert!(rang <= HOLD_NS + 1_000, "rang at {rang} ns");
        assert_eq!(
            rung_after_a_lost_request(false),
            None,
            "without the timer the bell waits for the next event"
        );
    }

    #[test]
    fn a_frame_waits_no_longer_than_hold_ns_for_the_bell() {
        let mut hold = Hold::new();
        assert!(hold.waits(true, 1_000));
        assert!(hold.on());
        assert!(hold.waits(true, 1_000 + HOLD_NS - 1));
        assert!(!hold.waits(true, 1_000 + HOLD_NS), "the bound rings");
        assert!(!hold.on());
        // A queue that never empties still rings every HOLD_NS or so.
        let bells = bells_for(100, |_| true);
        assert!((5..=10).contains(&bells), "{bells} bells for 1 ms of calls");
        assert!(!hold.waits(false, 5));
    }

    #[test]
    fn a_frame_that_came_while_the_interrupts_went_on_continues_the_run() {
        use core::cell::Cell;
        // The gap: the queue is empty at the last look of the step and a
        // frame is there after the interrupts are on.
        let on = Cell::new(false);
        let told = Cell::new(0);
        let settled = settle_interrupts(
            false,
            || {
                told.set(told.get() + 1);
                true
            },
            |v| on.set(v),
            || on.get(),
        );
        assert!(
            settled,
            "without the second look the run ends with the frame waiting"
        );
        assert_eq!(told.get(), 1);
        assert!(
            !on.get(),
            "the interrupts are off again while the run goes on"
        );
        // A run that goes on asks for no look and keeps the interrupts off.
        let settled = settle_interrupts(true, || false, |v| on.set(v), || true);
        assert!(settled);
        assert!(!on.get());
        // Nothing in the queue: the interrupts stay on.
        let settled = settle_interrupts(false, || false, |v| on.set(v), || false);
        assert!(!settled);
        assert!(on.get());
    }

    #[test]
    fn a_step_that_ends_its_receiving_keeps_the_frames_it_took() {
        let mut budget = Budget::with(4, 4);
        assert!(budget.take_rx() && budget.take_rx());
        budget.end_rx();
        assert_eq!((budget.rx_left(), budget.spent()), (0, (2, 0)));
        assert!(!budget.take_rx());
        assert!(budget.take_tx());
        assert_eq!(budget.spent(), (2, 1));
    }

    #[test]
    fn the_loop_keeps_frames_in_order_and_holds_the_place_until_done() {
        let mut book = LoopBook::new();
        assert_eq!(book.pop(), None);
        let a = book.push().unwrap();
        let b = book.push().unwrap();
        assert_ne!(a, b);
        assert_eq!(book.waiting(), 2);
        assert_eq!(book.pop(), Some(a));
        // The frame read is still held: its reply goes to the next place.
        let c = book.push().unwrap();
        assert!(c != a && c != b);
        book.done();
        assert_eq!(book.pop(), Some(b));
        assert_eq!(book.pop(), Some(c));
        assert_eq!(book.pop(), None);
    }

    #[test]
    fn the_loop_refuses_a_frame_when_it_is_full() {
        let mut book = LoopBook::new();
        for _ in 0..LOOP_FRAMES {
            assert!(book.push().is_some());
        }
        assert_eq!(book.push(), None);
        assert!(book.pop().is_some());
        assert_eq!(book.push(), None, "a place is free after done alone");
        assert_eq!(book.done(), Some(0));
        assert!(book.push().is_some());
        assert_eq!(book.waiting(), LOOP_FRAMES);
    }

    #[test]
    fn the_step_of_waking_tells_eight_and_checks_thirty_two() {
        let mut budget = WakeBudget::new();
        for _ in 0..WAKE_TELLS {
            assert!(budget.take_tell());
        }
        assert!(!budget.take_tell());
        for _ in 0..WAKE_CHECKS {
            assert!(budget.take_check());
        }
        assert!(!budget.take_check());
    }

    #[test]
    fn a_step_receives_and_sends_a_batch_of_frames() {
        let mut budget = Budget::new();
        for _ in 0..STEP_RX {
            assert!(budget.take_rx());
        }
        assert!(!budget.take_rx());
        assert_eq!(budget.tx_left(), STEP_TX);
        for _ in 0..STEP_TX {
            assert!(budget.take_tx());
        }
        assert!(!budget.take_tx());
        assert_eq!(budget.spent(), (STEP_RX, STEP_TX));
        assert_eq!(budget.rx_left(), 0);
    }

    #[test]
    fn a_step_of_receiving_answers_as_many_frames_and_a_step_of_sending_receives_none() {
        let mut receiving = Budget::receiving();
        assert_eq!(receiving.rx_left(), STEP_RX);
        assert_eq!(receiving.tx_left(), STEP_RX);
        assert!(receiving.take_rx());
        let mut sending = Budget::sending();
        assert!(!sending.take_rx());
        assert_eq!(sending.tx_left(), STEP_TX);
        assert_eq!(Budget::with(3, 5).spent(), (0, 0));
    }

    /// The last of the pool's buffers goes round the loop many times, as the
    /// seeding of neighbours and the receiving without answers do in idle: no
    /// buffer is lost and the list of returned ones never overflows.
    #[test]
    fn buffers_of_the_loop_go_back_to_the_pool_after_many_seeds_without_answers() {
        let ring = LoopRing::new();
        let mut pool = TxBook::new();
        for _ in 0..200 {
            // The seeding of two ARP replies.
            while let Some(n) = ring.take_returned() {
                assert!(pool.release(n));
            }
            for _ in 0..2 {
                let n = pool.alloc().expect("a buffer");
                assert!(ring.push(n, 42));
            }
            // The reception of them, with no answer.
            while let Some(_frame) = ring.pop() {
                ring.done();
            }
        }
        while let Some(n) = ring.take_returned() {
            assert!(pool.release(n));
        }
        assert_eq!(pool.free(), TX_BUFFERS);
        assert_eq!(ring.dropped(), 0);
    }

    #[test]
    fn a_frame_of_sending_leaves_a_place_for_the_answer_to_the_frame_being_read() {
        let mut book = LoopBook::new();
        let mut built = 0;
        while book.room_to_send() {
            book.push().unwrap();
            built += 1;
        }
        assert_eq!(built, LOOP_FRAMES - 1);
        // The answers to the frames read: each takes the place the stack needs
        // while its frame is still held, and none is lost.
        for _ in 0..built {
            book.pop().unwrap();
            assert!(book.push().is_some(), "an answer finds a place");
            book.done();
        }
    }

    #[test]
    fn a_full_queue_of_orphans_loses_no_live_one() {
        // A live stream is a place whose time is odd; the others went.
        let live = |_place: usize, at: u64| at % 2 == 1;
        let mut q = OrphanQueue::<8>::new();
        // A young live head, then entries that go stale (closed in the
        // middle), until the queue is full.
        q.push(0, 1, live);
        for k in 1..8 {
            q.push(k, 2 * k as u64, live);
        }
        assert_eq!(q.len(), 8);
        // A new live stream: the stale ones are dropped and the head stays.
        q.push(9, 21, live);
        assert_eq!(q.len(), 2);
        assert_eq!(q.get(0), Some((0, 1)));
        assert_eq!(q.get(1), Some((9, 21)));
        assert_eq!(q.front(live), Some((0, 1)));
        q.pop();
        assert_eq!(q.front(live), Some((9, 21)));
        q.pop();
        assert_eq!(q.front(live), None);
        assert!(q.is_empty());
    }

    #[test]
    fn compacting_a_wrapped_queue_keeps_every_live_entry() {
        // The head is in the middle of the array and the entries run over
        // its end; the live ones are the odd times.
        let live = |_place: usize, at: u64| at % 2 == 1;
        let mut q = OrphanQueue::<8>::new();
        for k in 0..6u64 {
            q.push(k as usize, 100 + k, |_, _| true);
        }
        for _ in 0..6 {
            q.pop();
        }
        // Head at 6: eight entries wrap to 0..6.
        let times = [3u64, 5, 7, 8, 10, 12, 14, 16];
        for (k, at) in times.into_iter().enumerate() {
            q.push(10 + k, at, |_, _| true);
        }
        assert_eq!(q.len(), 8);
        q.push(30, 31, live);
        assert_eq!(q.len(), 4);
        let got: Vec<_> = (0..q.len()).map(|k| q.get(k).unwrap()).collect();
        assert_eq!(got, vec![(10, 3), (11, 5), (12, 7), (30, 31)]);
    }

    #[test]
    fn a_walk_round_visits_each_place_once_and_resumes() {
        let marked = [true, false, true, true, false, true, true, false];
        let next = |from: usize| (from..marked.len()).find(|&i| marked[i]);
        // Two places a call: 0 2 | 3 5 | 6, and the third call reaches the end.
        let mut cursor = 0;
        let mut seen = Vec::new();
        let mut calls = 0;
        loop {
            calls += 1;
            assert!(calls < 10, "the walk must end");
            let done = walk_round(&mut cursor, 2, next, |m| {
                seen.push(m);
                true
            });
            if done {
                break;
            }
        }
        assert_eq!(seen, vec![0, 2, 3, 5, 6]);
        assert_eq!(calls, 3);
        assert_eq!(cursor, 0, "the next walk starts at the beginning");
        // A visit that leaves the place keeps the cursor on it.
        let mut cursor = 0;
        assert!(!walk_round(&mut cursor, 16, next, |m| m != 3));
        assert_eq!(cursor, 3);
        // Many marked places: a call looks at CHECKS of them at most.
        let all = |from: usize| (from < 100).then_some(from);
        let mut cursor = 0;
        let mut count = 0;
        assert!(!walk_round(&mut cursor, 32, all, |_| {
            count += 1;
            true
        }));
        assert_eq!((count, cursor), (32, 32));
    }

    #[test]
    fn the_queue_goes_round_its_array() {
        let live = |_: usize, _: u64| true;
        let mut q = OrphanQueue::<4>::new();
        for round in 0..10u64 {
            q.push(1, round, live);
            q.push(2, round, live);
            assert_eq!(q.front(live).map(|e| e.1), Some(round));
            q.pop();
            q.pop();
        }
        assert!(q.is_empty());
    }

    #[test]
    fn a_key_a_client_made_up_names_no_operation() {
        assert_eq!(op_index(0, 128), None);
        assert_eq!(op_index(1 << 32, 128), None, "generation only");
        assert_eq!(op_index(129, 128), None);
        assert_eq!(op_index(u64::MAX, 128), None);
        assert_eq!(op_index(1, 128), Some(0));
        assert_eq!(op_index((7 << 32) | 128, 128), Some(127));
    }

    #[test]
    fn the_next_step_goes_round_the_bits() {
        let order = [16, 1, 4, 2, 8];
        // Receiving asks for itself again: the others still run.
        let all = 16 | 1 | 4 | 2 | 8;
        let mut last = 0;
        let mut run = Vec::new();
        for _ in 0..5 {
            let at = next_bit(&order, all, last).unwrap();
            run.push(order[at]);
            last = at;
        }
        assert_eq!(run, [1, 4, 2, 8, 16]);
        assert_eq!(next_bit(&order, 16, 0), Some(0), "alone it runs again");
        assert_eq!(next_bit(&order, 0, 0), None);
        assert_eq!(next_bit(&order, 8 | 16, 2), Some(4));
    }

    #[test]
    fn the_loop_holds_the_frames_of_two_steps() {
        const { assert!(LOOP_FRAMES >= 2 * STEP_TX && LOOP_FRAMES >= 2 * STEP_RX) };
    }

    #[test]
    fn abandon_lets_go_of_four_at_most() {
        let left = core::cell::Cell::new(10);
        let mut one = || {
            if left.get() == 0 {
                return false;
            }
            left.set(left.get() - 1);
            true
        };
        assert_eq!(abandon_portion(&mut one), (4, true));
        assert_eq!(abandon_portion(&mut one), (4, true));
        assert_eq!(left.get(), 2);
        assert_eq!(abandon_portion(&mut one), (2, false));
        assert_eq!(abandon_portion(&mut one), (0, false));
    }

    /// A model of the switch for `drive`: every step is followed by another until `left` steps
    /// have run.
    struct Model {
        left: u32,
        steps: u32,
        interrupts: u32,
    }

    impl Stepper for Model {
        fn step(&mut self, interrupt: bool) -> bool {
            self.steps += 1;
            self.interrupts += u32::from(interrupt);
            self.left -= 1;
            self.left > 0
        }
    }

    #[test]
    fn the_loop_of_the_thread_steps_while_steps_follow_and_tells_the_first_of_the_interrupt() {
        let mut m = Model {
            left: 1_000,
            steps: 0,
            interrupts: 0,
        };
        drive(&mut m, true);
        assert_eq!((m.steps, m.interrupts), (1_000, 1));
        let mut m = Model {
            left: 1,
            steps: 0,
            interrupts: 0,
        };
        drive(&mut m, false);
        assert_eq!((m.steps, m.interrupts), (1, 0));
    }

    #[test]
    fn the_budget_of_a_period_stops_the_consumers_and_the_next_period_gives_it_back() {
        let mut p = Period::new();
        p.refresh(5_000_000);
        let mut entries = 0;
        while p.left() {
            p.spend(1_000);
            entries += 1;
        }
        assert_eq!(entries, CONSUMER_SHARE_DEFAULT_NS / 1_000);
        assert!(!p.left(), "the budget is spent");
        assert_eq!(
            p.remaining(5_000_000 + 400_000),
            CONSUMER_PERIOD_NS - 400_000
        );
        p.refresh(5_000_000 + CONSUMER_PERIOD_NS - 1);
        assert!(!p.left(), "the period has not ended");
        p.refresh(5_000_000 + CONSUMER_PERIOD_NS);
        assert!(p.left());
        // A late step does not move the grid: a step at 7.9 ms of the third period after the
        // first finds a period that began on the grid, 100 us from its end.
        p.spend(CONSUMER_SHARE_DEFAULT_NS);
        p.refresh(5_000_000 + 2 * CONSUMER_PERIOD_NS + 900_000);
        assert!(p.left(), "a new period");
        assert_eq!(
            p.remaining(5_000_000 + 2 * CONSUMER_PERIOD_NS + 900_000),
            100_000
        );
        // The consumers together hold 80 % of the switch's period at most.
        const { assert!(CONSUMER_SHARE_DEFAULT_NS * 10 <= CONSUMER_PERIOD_NS * 8) };
    }

    #[test]
    fn a_period_stops_the_consumers_at_its_share() {
        let mut p = Period::with_share(250_000);
        p.refresh(7_000_000);
        for _ in 0..24 {
            p.spend(10_000);
        }
        assert!(p.left(), "240 us of 250 us");
        p.spend(10_000);
        assert!(!p.left(), "250 us of 250 us");
        p.refresh(7_000_000 + CONSUMER_PERIOD_NS);
        assert!(p.left(), "the next grid gives the share back");
    }

    #[test]
    fn the_share_follows_the_switch_budget() {
        assert_eq!(consumer_share(Some(400_000)), 250_000);
        assert_eq!(consumer_share(Some(150_000)), 37_500);
        assert_eq!(consumer_share(None), CONSUMER_SHARE_DEFAULT_NS);
    }
}
