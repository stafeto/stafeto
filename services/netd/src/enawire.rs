// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The wire of the switch when the device is an ENA: one queue pair
//! (`ena::Io`) between the device and the rings of the stack's lane, with
//! the books of the buffers. The switch thread of `ena_switch.rs` calls
//! `step` once a step; everything here is a decision on buffers and rings
//! and runs on the host against the model of the device.
//!
//! The buffers are the object `net` as for Virtio: 512 of `BUFFER_LEN`
//! bytes, 0 to 255 for receiving and 256 to 511 for sending, a frame lying
//! `HDR_LEN` bytes into its buffer (the header stays zero: the stack checks
//! the sums itself). A buffer of receiving is the device's from the moment
//! it is in the queue until its completion, then the stack's until it comes
//! back through `rx_back`; a buffer of sending is the pool's, lent to the
//! stack, the device's from its submission to its completion. The admin
//! side tells the pair is up or down by an epoch (`sync`): an odd epoch is
//! down (a reset is in progress) and the queues are not touched; the next
//! even one is a fresh pair, over which every buffer the device held is
//! given again (receiving) or taken back to the pool (sending, as sent
//! without a confirmation).
//!
//! One step makes at most `SWITCH_BACK` buffers of each kind given back,
//! `SWITCH_TX` frames submitted, `RECLAIM_STEP` completions taken, `SWITCH_RX`
//! frames received and two doorbells; each call of the library makes at most
//! one register access (a head write after half a queue, a doorbell).
//! `Step::bound_accesses` is that sum on constants.

use crate::frames::{self, HDR_LEN, RxFrame};
use crate::ring::{
    RECLAIM_STEP, RX_AHEAD, RX_BUFFERS, SWITCH_BACK, SWITCH_RX, SWITCH_TX, TX_SHARE,
};
use crate::spsc::{Spsc, pack_frame, unpack_frame};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use ena::io::{Buffers, Info, Io, PIECE_LEN, PIECES_MAX, Taken};
use ena::txwd::{Hints, Policy, TxWatch};
use ena::{Platform, Region};
use virtio_net::books::{BUFFERS, TxBook};

/// The rings of the lane the wire serves.
pub struct Rings<'a> {
    pub rx_ready: &'a Spsc<256>,
    pub rx_back: &'a Spsc<256>,
    pub tx_sub: &'a Spsc<256>,
    pub tx_supply: &'a Spsc<256>,
    pub tx_back: &'a Spsc<256>,
    /// The stack found no buffer of sending free (the switch wakes it when it
    /// lends some).
    pub starved: &'a AtomicBool,
}

/// The pair's epoch, shared by the admin side and the switch thread: `now` is the admin side's
/// word (odd while the queues are not usable, even and new for each pair), `seen` the last epoch
/// the switch thread moved to (`Wire::follow`). The admin side touches the device after a
/// reset began only once `quiet` says the switch thread has left the old pair.
pub struct Epoch {
    now: AtomicU32,
    seen: AtomicU32,
}

impl Epoch {
    pub const fn new() -> Self {
        Epoch {
            now: AtomicU32::new(1),
            seen: AtomicU32::new(1),
        }
    }

    /// The admin side's epoch.
    pub fn now(&self) -> u32 {
        self.now.load(Ordering::Acquire)
    }

    /// The pair stops being usable: even to odd.
    pub fn down(&self) {
        let epoch = self.now.load(Ordering::Relaxed);
        if epoch.is_multiple_of(2) {
            self.now.store(epoch + 1, Ordering::Release);
        }
    }

    /// A fresh pair is made: odd to even.
    pub fn up(&self) {
        let epoch = self.now.load(Ordering::Relaxed);
        if epoch % 2 == 1 {
            self.now.store(epoch + 1, Ordering::Release);
        }
    }

    /// The switch thread has moved to the admin side's epoch, so it is not inside a step of
    /// an older pair. Only the admin side writes `now`.
    pub fn quiet(&self) -> bool {
        cfg!(feature = "break-epoch-unconfirmed")
            || self.seen.load(Ordering::Acquire) == self.now.load(Ordering::Relaxed)
    }
}

impl Default for Epoch {
    fn default() -> Self {
        Self::new()
    }
}

/// What a step did, for the switch thread's decisions after it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Step {
    /// Frames were put in the ring of the stack: wake it.
    pub passed: bool,
    /// Buffers of sending were lent to a stack that was out of them: wake it.
    pub lent: bool,
    /// Another step follows at once.
    pub more: bool,
    /// A completion the pair does not know: the queue is out of step, the
    /// admin side must reset the device.
    pub broken: bool,
}

/// The counters of the wire since the start.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub rx: u64,
    pub tx: u64,
    /// The bytes of the frames the device handed over and of those queued to send, from the
    /// Ethernet header, without the check sum.
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    /// Frames dropped on the way in (no room in the lane, not a frame, in pieces).
    pub rx_dropped: u64,
    /// Frames of the stack that went nowhere (the pair was down, or the queue full).
    pub tx_dropped: u64,
    /// Buffers given back twice, the stack's mistake.
    pub doubles: u64,
    /// The pairs that were made (the first and each after a reset).
    pub builds: u32,
    /// Frames in the device's queue of sending that were older than the device's hint when a
    /// check looked (`ena::txwd`), completions that came after that count, and the resets the
    /// watchdog asked for.
    pub tx_missing: u64,
    pub tx_late: u64,
    pub tx_resets: u32,
    /// Frames that came in several buffers, and the buffers of sending the frames that went out in
    /// several took beyond their first (large frames, `jumbo` of `netd.conf`).
    pub rx_big: u64,
    pub tx_big: u64,
    /// Frames of the wire longer than the interface takes (`Wire::set_frame_max`), dropped.
    pub rx_long: u64,
}

/// The accesses to the registers of the device the longest step makes: two
/// doorbells, a head write for receiving, and one for sending.
pub const ACCESSES_PER_STEP: usize = 4;

pub struct Wire<P: Platform + Clone> {
    p: P,
    mem: Region,
    bufs: Buffers,
    io: Option<Io<P>>,
    epoch: u32,
    /// The buffers of receiving the device holds or is to hold: every one the
    /// stack does not.
    rx_out: [u64; RX_BUFFERS / 64],
    /// The buffers of sending in the device's queue (`n - RX_BUFFERS`).
    tx_out: [u64; RX_BUFFERS / 64],
    book: TxBook,
    /// Who each buffer of sending in the queue was submitted for (`submit`).
    owner: [u8; RX_BUFFERS],
    /// The buffers of sending that stand for a frame the device reads from the cells of a consumer.
    zc_tok: [bool; RX_BUFFERS],
    counts: Counts,
    /// When each buffer of sending went to the device, for the watchdog of the missing
    /// completions.
    watch: TxWatch<RX_BUFFERS>,
    /// The clock of the step in progress (`tick`): one read for all the frames of a burst.
    clock: u64,
    /// Whether `tick` ran before, and the time since the step before.
    ticked: bool,
    gap_ns: u64,
    /// Frames got new stamps after a gap and no completion was reaped since.
    restamped: bool,
    /// The last reclaim took all it may: more completions may be waiting.
    reclaim_full: bool,
    /// The longest frame the wire takes in: the Ethernet header and the MTU the device was
    /// asked for (`set_frame_max`).
    frame_max: usize,
    /// A frame that came in several buffers, put together.
    big: [u8; PIECES_MAX * PIECE_LEN],
    /// The buffers after the first of each frame of sending that took several, by its first
    /// buffer (`n - RX_BUFFERS`), and how many there are (0 for a frame of one buffer).
    chain: [[u16; PIECES_MAX - 1]; RX_BUFFERS],
    chain_len: [u8; RX_BUFFERS],
}

/// A request for a reset as the switch thread writes it for the admin thread: the epoch of the
/// pair it saw, then the reason plus one in the low byte.
pub fn pack_ask(epoch: u32, reason: u32) -> u64 {
    u64::from(epoch) << 8 | u64::from(reason + 1)
}

/// The reason of a request, when it is for the pair of `epoch` that stands now: a request made
/// for an earlier pair (the device was reset since) is dropped, so a recovery is not reset again.
pub fn unpack_ask(word: u64, epoch: u32) -> Option<u32> {
    let reason = (word & 0xff) as u32;
    (reason != 0 && (word >> 8) as u32 == epoch).then(|| reason - 1)
}

/// What `Wire::rx_take` found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rx {
    /// No completion waits.
    Empty,
    /// A frame of `len` bytes after the header, in receiving buffer `n`; `sum_ok` says the device
    /// checked the sums of the segment and found them good (the owner still looks at the IPv4
    /// header and the protocol before it vouches for the segment, `sums::wire_sum_ok`).
    Frame { n: u16, len: usize, sum_ok: bool },
    /// A frame that came in several buffers, put together in `Wire::big` (`len` bytes, from the
    /// Ethernet header); its buffers are back in the queue already. `sum_ok` as for `Frame`.
    Big { len: usize, sum_ok: bool },
    /// A completion that was no frame: counted, the buffer is back in the queue.
    Skipped,
    /// A completion the pair does not know: the queue is out of step.
    Broken,
}

fn bit(map: &[u64], n: usize) -> bool {
    map[n / 64] >> (n % 64) & 1 != 0
}

fn set(map: &mut [u64], n: usize, on: bool) {
    if on {
        map[n / 64] |= 1 << (n % 64);
    } else {
        map[n / 64] &= !(1 << (n % 64));
    }
}

impl<P: Platform + Clone> Wire<P> {
    /// The wire over the queues in `mem` (from `ena::io::IO_AT`) and the buffers
    /// `bufs`, which the device addresses as `bufs.pa`. Down until `sync` gets an even epoch (the first is 1, down).
    pub fn new(p: P, mem: Region, bufs: Buffers) -> Wire<P> {
        Wire {
            p,
            mem,
            bufs,
            io: None,
            epoch: 1,
            rx_out: [u64::MAX; RX_BUFFERS / 64],
            tx_out: [0; RX_BUFFERS / 64],
            book: TxBook::new(),
            owner: [0; RX_BUFFERS],
            zc_tok: [false; RX_BUFFERS],
            counts: Counts::default(),
            watch: TxWatch::new(),
            clock: 0,
            ticked: false,
            gap_ns: 0,
            restamped: false,
            reclaim_full: false,
            frame_max: frames::MAX_FRAME,
            big: [0; PIECES_MAX * PIECE_LEN],
            chain: [[0; PIECES_MAX - 1]; RX_BUFFERS],
            chain_len: [0; RX_BUFFERS],
        }
    }

    /// The longest frame the wire takes in, the Ethernet header and the MTU of the device
    /// (`frames::MAX_FRAME` until the owner says more): a longer frame is dropped and counted.
    pub fn set_frame_max(&mut self, bytes: usize) {
        self.frame_max = bytes.clamp(frames::MAX_FRAME, PIECES_MAX * PIECE_LEN);
    }

    /// The frame of the last `Rx::Big`.
    pub fn big(&self, len: usize) -> &[u8] {
        &self.big[..len]
    }

    /// The time of the step that starts: every frame submitted in it carries this stamp, so
    /// the clock is read once for a burst and not once for a frame.
    pub fn tick(&mut self, now: u64) {
        self.gap_ns = if self.ticked {
            now.saturating_sub(self.clock)
        } else {
            0
        };
        self.ticked = true;
        self.clock = now;
    }

    /// The check of the watchdog for missing completions of sending, when one is due: at most
    /// `ena::txwd::ENTRIES_PER_CHECK` slots, no register access. `link_up` is the admin side's
    /// view of the link (a down link ages nothing) and `hints` what the device gave. True when
    /// the device must be reset with `ena::regs::RESET_MISS_TX_CMPL`; asked once for a pair.
    pub fn watch(&mut self, link_up: bool, hints: Hints) -> bool {
        if cfg!(feature = "break-no-txwd") || self.io.is_none() || !self.watch.due(self.clock) {
            return false;
        }
        // More completions may be waiting than the last reclaim took: look next step.
        if self.reclaim_full {
            return false;
        }
        let policy = Policy::resolve(hints, RX_BUFFERS);
        // This thread was away for longer than a timeout: completions that are waiting in the
        // queue would count as missing. The frames get new stamps (the reference driver asks
        // for twice the timeout and resets for suspected poll starvation, reason 15).
        // One new stamp until a completion is reaped: gaps that follow one another would
        // put off the reset of a stuck queue without end.
        if self.gap_ns > policy.timeout_ns.max(2 * ena::txwd::CHECK_NS)
            && (!self.restamped || cfg!(feature = "break-txwd-restamp-always"))
        {
            // A gap that found no older frame leaves the new stamp for a later one.
            if self.watch.restamp(self.clock) {
                self.restamped = true;
            }
            return false;
        }
        let check = self.watch.check(self.clock, link_up, policy);
        self.counts.tx_missing = self.watch.seen();
        if check.reset {
            self.counts.tx_resets += 1;
        }
        check.reset
    }

    pub fn counts(&self) -> Counts {
        self.counts
    }

    pub fn is_up(&self) -> bool {
        self.io.is_some()
    }

    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// The start of a step: moves to the epoch of `word`. A change is confirmed after the
    /// stores to the old pair's rings (its doorbells included) are ordered, which lets the
    /// admin side reset the device and zero the queues.
    pub fn follow(&mut self, word: &Epoch, info: impl FnOnce() -> Info) {
        let epoch = word.now();
        if epoch == self.epoch {
            return;
        }
        self.sync(epoch, info());
        self.p.wmb();
        word.seen.store(epoch, Ordering::Release);
    }

    /// The admin side's word: `epoch` and, when it is even, what the device
    /// told of the pair. A new epoch makes a fresh pair; the same one does nothing.
    pub fn sync(&mut self, epoch: u32, info: Info) {
        if epoch == self.epoch {
            return;
        }
        let had = self.io.take().is_some();
        self.epoch = epoch;
        self.watch.clear();
        self.restamped = false;
        self.chain_len = [0; RX_BUFFERS];
        self.zc_tok = [false; RX_BUFFERS];
        // The buffers of sending the old pair held went without a confirmation.
        if had {
            for i in 0..RX_BUFFERS {
                if bit(&self.tx_out, i) {
                    set(&mut self.tx_out, i, false);
                    self.book.release((RX_BUFFERS + i) as u16);
                }
            }
        }
        if epoch % 2 == 1 {
            return;
        }
        // SAFETY: the owner of the wire promised the memory of `mem` and `bufs`
        // for as long as it lives (the caller of the first `new` of this pair), and
        // the previous pair of the same queues was dropped above.
        let mut io = unsafe { Io::new(self.p.clone(), self.mem, self.bufs, info) };
        for n in 0..RX_BUFFERS {
            if bit(&self.rx_out, n) && !io.rx_give(n as u16) {
                set(&mut self.rx_out, n, false);
            }
        }
        io.rx_bell();
        self.io = Some(io);
        self.counts.builds += 1;
    }

    /// A buffer of receiving back from the stack: it goes into the queue when the
    /// pair is up, and at the next pair otherwise.
    fn rx_free(&mut self, n: u16) {
        let i = usize::from(n);
        if bit(&self.rx_out, i) {
            self.counts.doubles += 1;
            return;
        }
        set(&mut self.rx_out, i, true);
        if let Some(io) = self.io.as_mut()
            && !io.rx_give(n)
        {
            set(&mut self.rx_out, i, false);
        }
    }

    fn buffer(&self, n: u16) -> &'static mut [u8] {
        // SAFETY: the device returned the buffer (its completion came) or never
        // held it, and the caller of `step` is the only thread that touches the
        // buffers of receiving before they reach the lane.
        unsafe { virtio_net::rings::buffer_at(self.bufs.va, n) }
    }

    /// What the stack gave back: buffers of receiving (a buffer of sending that came through
    /// that ring goes to the pool) and buffers of sending it did not use.
    pub fn take_back(&mut self, lane: &Rings<'_>) {
        for _ in 0..SWITCH_BACK {
            let Some(word) = lane.rx_back.pop() else {
                break;
            };
            let n = word as u16;
            if usize::from(n) >= RX_BUFFERS {
                // A buffer of sending that came back through the other ring.
                self.book.release(n);
            } else {
                self.rx_free(n);
            }
        }
        for _ in 0..SWITCH_BACK {
            let Some(word) = lane.tx_back.pop() else {
                break;
            };
            self.book.release(word as u16);
        }
    }

    /// The frame in sending buffer `n` goes in the queue of sending on `owner`'s account
    /// (kept for `reclaim`). A buffer that is not a buffer of sending, or a queue that is down
    /// or full, takes the buffer back to the pool and counts the frame as dropped. True when
    /// queued.
    pub fn submit(&mut self, n: u16, len: u16, owner: u8) -> bool {
        let taken = usize::from(n) >= RX_BUFFERS
            && usize::from(n) < BUFFERS
            && self.io.as_mut().is_some_and(|io| io.tx_submit(n, len));
        if taken {
            let i = usize::from(n) - RX_BUFFERS;
            set(&mut self.tx_out, i, true);
            self.chain_len[i] = 0;
            self.owner[i] = owner;
            self.watch.sent(i, self.clock);
            self.counts.tx += 1;
            self.sent_bytes(usize::from(len), owner);
        } else {
            self.book.release(n);
            self.counts.tx_dropped += 1;
        }
        taken
    }

    /// `submit` for a frame whose sums the device completes (the queue in the device).
    pub fn submit_sum(&mut self, n: u16, len: u16, owner: u8, sum: ena::io::TxSum) -> bool {
        let taken = usize::from(n) >= RX_BUFFERS
            && usize::from(n) < BUFFERS
            && self
                .io
                .as_mut()
                .is_some_and(|io| io.tx_submit_with(n, len, sum));
        if taken {
            let i = usize::from(n) - RX_BUFFERS;
            set(&mut self.tx_out, i, true);
            self.chain_len[i] = 0;
            self.owner[i] = owner;
            self.watch.sent(i, self.clock);
            self.counts.tx += 1;
            self.sent_bytes(usize::from(len), owner);
        } else {
            self.book.release(n);
            self.counts.tx_dropped += 1;
        }
        taken
    }

    /// A frame for the queue of sending in the device whose body the device reads where it lies
    /// (the cells of a consumer, kernel decision llq, 2026-12-18): `header` goes in the line,
    /// `body` is the pieces the device reads (its addresses and bytes), `sum` what is asked of it.
    /// A buffer of the pool stands for the frame in the books (its number is the request of the
    /// completion), on `owner`'s account. False, with nothing taken, when the pool has none, the
    /// pair is down, the queue is not in the device or it takes no more. Nothing is
    /// counted then: the caller sends the frame by the copy, which counts it.
    pub fn submit_push(
        &mut self,
        header: &[u8],
        body: &[(u64, u16)],
        sum: ena::io::TxSum,
        owner: u8,
    ) -> bool {
        if self.io.is_none() {
            return false;
        }
        let Some(n) = self.book.alloc() else {
            return false;
        };
        let queued = self.io.as_mut().is_some_and(|io| {
            io.tx_push_zc(&ena::io::Push {
                header,
                body,
                req: n,
                sum,
            })
        });
        if !queued {
            self.book.release(n);
            return false;
        }
        let i = usize::from(n) - RX_BUFFERS;
        set(&mut self.tx_out, i, true);
        self.chain_len[i] = 0;
        self.zc_tok[i] = true;
        self.owner[i] = owner;
        self.watch.sent(i, self.clock);
        self.counts.tx += 1;
        let read: usize = body.iter().map(|&(_, len)| usize::from(len)).sum();
        self.sent_bytes(header.len() + read, owner);
        true
    }

    /// The frame (`frame.len()` bytes from the Ethernet header, more than a buffer of sending
    /// holds, `PIECE_LEN`) goes in the queue of sending in as many buffers of the pool as it
    /// needs, one descriptor for each, on `owner`'s account. The number of buffers it took (the
    /// caller counts that many on the account), or 0 when the pool has too few, the pair is down
    /// or the queue is full: the frame is dropped and counted, and every buffer is back in the
    /// pool.
    pub fn submit_big(&mut self, frame: &[u8], owner: u8) -> usize {
        self.submit_big_with(frame, owner, ena::io::TxSum::default())
    }

    /// `submit_big` for a frame whose sums the device completes (`sum`; the queue in the device).
    pub fn submit_big_with(&mut self, frame: &[u8], owner: u8, sum: ena::io::TxSum) -> usize {
        let k = frame.len().div_ceil(PIECE_LEN);
        if k == 0 || k > PIECES_MAX || self.book.free() < k || self.io.is_none() {
            self.counts.tx_dropped += 1;
            return 0;
        }
        let mut pieces = [(0u16, 0u16); PIECES_MAX];
        for (slot, bytes) in pieces.iter_mut().zip(frame.chunks(PIECE_LEN)) {
            // The pool has `k` free buffers.
            let n = self.book.alloc().expect("a free buffer");
            self.buffer(n)[HDR_LEN..HDR_LEN + bytes.len()].copy_from_slice(bytes);
            *slot = (n, bytes.len() as u16);
        }
        let queued = self
            .io
            .as_mut()
            .is_some_and(|io| io.tx_submit_chain_with(&pieces[..k], sum));
        if !queued {
            for &(n, _) in &pieces[..k] {
                self.book.release(n);
            }
            self.counts.tx_dropped += 1;
            return 0;
        }
        let first = usize::from(pieces[0].0) - RX_BUFFERS;
        for (k, &(n, _)) in pieces[..k].iter().enumerate() {
            set(&mut self.tx_out, usize::from(n) - RX_BUFFERS, true);
            if k > 0 {
                self.chain[first][k - 1] = n;
            }
        }
        self.chain_len[first] = (k - 1) as u8;
        self.owner[first] = owner;
        self.watch.sent(first, self.clock);
        self.counts.tx += 1;
        self.counts.tx_big += 1;
        self.sent_bytes(frame.len(), owner);
        k
    }

    /// The bytes of a frame queued to send.
    fn sent_bytes(&mut self, bytes: usize, owner: u8) {
        // The deliberate break: a frame of a consumer of the switch adds nothing.
        if cfg!(feature = "break-net-bytes-consumer")
            && usize::from(owner) < crate::switchlogic::tables::MAX_CONSUMERS
        {
            return;
        }
        self.counts.tx_bytes += bytes as u64;
    }

    /// The completions of sending: each buffer returns to the pool and `each` hears the owner it
    /// was submitted for. True when a completion is one the pair does not know (the queue is
    /// out of step).
    pub fn reclaim(&mut self, mut each: impl FnMut(u8)) -> bool {
        self.reclaim_zc(|owner, _| each(owner))
    }

    /// `reclaim` that also says, for each completion, whether the frame was one whose body the
    /// device read from the cells of a consumer (`submit_push`): only those free entries of a
    /// ring, a copied frame of the same consumer frees none.
    pub fn reclaim_zc(&mut self, mut each: impl FnMut(u8, bool)) -> bool {
        let mut broken = false;
        let mut done = [0u16; RECLAIM_STEP];
        let mut taken = 0;
        self.reclaim_full = false;
        if let Some(io) = self.io.as_mut()
            && io
                .tx_reclaim(RECLAIM_STEP, |n| {
                    done[taken] = n;
                    taken += 1;
                })
                .is_err()
        {
            broken = true;
        }
        self.reclaim_full = taken == RECLAIM_STEP;
        for &n in &done[..taken] {
            let i = usize::from(n).wrapping_sub(RX_BUFFERS);
            if i < RX_BUFFERS && bit(&self.tx_out, i) {
                set(&mut self.tx_out, i, false);
                if !cfg!(feature = "break-txwd-restamp-kept") {
                    self.restamped = false;
                }
                if self.watch.done(i) {
                    self.counts.tx_late += 1;
                }
                self.book.release(n);
                each(self.owner[i], core::mem::take(&mut self.zc_tok[i]));
                // The buffers after the first of a frame of several go back with it, each on the
                // account of the owner.
                for k in 0..usize::from(self.chain_len[i]) {
                    let m = self.chain[i][k];
                    set(&mut self.tx_out, usize::from(m) - RX_BUFFERS, false);
                    self.book.release(m);
                    each(self.owner[i], false);
                }
                self.chain_len[i] = 0;
            } else {
                broken = true;
            }
        }
        broken
    }

    /// Lends buffers of sending to the stack while it holds fewer than `share` (the ring
    /// `tx_supply` and `held`, which the caller counts elsewhere). True when the stack was out
    /// of them and has some now (wake it).
    pub fn lend(&mut self, lane: &Rings<'_>, share: usize, held: usize) -> bool {
        let mut lent = false;
        while lane.tx_supply.len() + held < share {
            let Some(n) = self.book.alloc() else {
                break;
            };
            if !lane.tx_supply.push(u32::from(n)) {
                self.book.release(n);
                break;
            }
            lent = true;
        }
        lent && !lane.tx_supply.is_empty() && lane.starved.swap(false, Ordering::AcqRel)
    }

    /// A free buffer of sending for the caller's own frame; give it back with `tx_release`
    /// or `submit`.
    pub fn tx_alloc(&mut self) -> Option<u16> {
        self.book.alloc()
    }

    pub fn tx_release(&mut self, n: u16) {
        self.book.release(n);
    }

    /// The buffers of sending in the pool.
    /// Whether the queue of sending lies in the device (LLQ).
    pub fn llq_on(&self) -> bool {
        self.io.as_ref().is_some_and(|io| io.llq().is_some())
    }

    pub fn tx_free(&self) -> usize {
        self.book.free()
    }

    /// The bytes of buffer `n` (receiving or sending) the caller holds: the frame lies
    /// `HDR_LEN` bytes in.
    pub fn bytes(&mut self, n: u16) -> &'static mut [u8] {
        self.buffer(n)
    }

    /// The next frame of the wire: a buffer the device holds no more, with the length of its
    /// frame, or the end of the completions. Completions that are no frame (in pieces, too
    /// long, martian or not Ethernet) are counted and their buffers go back at once. A frame's
    /// buffer is the caller's until it goes to a lane (`passed`) or back (`dropped`).
    pub fn rx_take(&mut self) -> Rx {
        let taken = match self.io.as_mut() {
            Some(io) => io.rx_frame(),
            None => Ok(Taken::Empty),
        };
        let (pieces, sum_ok) = match taken {
            Ok(Taken::Empty) => return Rx::Empty,
            Err(_) => return Rx::Broken,
            Ok(Taken::Dropped(pieces)) => {
                if !self.claim(&pieces) {
                    return Rx::Broken;
                }
                self.counts.rx_dropped += 1;
                for &n in pieces.buffers() {
                    self.rx_free(n);
                }
                return Rx::Skipped;
            }
            Ok(Taken::Frame { pieces, sum_ok }) => (pieces, sum_ok),
        };
        if !self.claim(&pieces) {
            return Rx::Broken;
        }
        if pieces.count == 1 {
            let n = pieces.n[0];
            let slice = self.buffer(n);
            slice[..HDR_LEN].fill(0);
            let used = HDR_LEN + usize::from(pieces.len[0]);
            let frame = pieces.len[0] > 0 && used <= slice.len();
            return match frames::classify_ena(slice, used, self.frame_max) {
                RxFrame::Frame(len) if frame => {
                    self.counts.rx_bytes += len as u64;
                    Rx::Frame { n, len, sum_ok }
                }
                other => {
                    if frame
                        && other == RxFrame::Invalid
                        && usize::from(pieces.len[0]) > self.frame_max
                    {
                        self.counts.rx_long += 1;
                    }
                    self.counts.rx_dropped += 1;
                    self.rx_free(n);
                    Rx::Skipped
                }
            };
        }
        // A frame in several buffers: put together in one place, the buffers back to the device.
        let total = pieces.total();
        let mut at = 0;
        for k in 0..pieces.count {
            let len = usize::from(pieces.len[k]);
            let from = &self.buffer(pieces.n[k])[HDR_LEN..HDR_LEN + len];
            self.big[at..at + len].copy_from_slice(from);
            at += len;
        }
        for &n in pieces.buffers() {
            self.rx_free(n);
        }
        if total > self.frame_max {
            self.counts.rx_long += 1;
            self.counts.rx_dropped += 1;
            return Rx::Skipped;
        }
        match frames::classify_frame(&self.big[..total], self.frame_max) {
            RxFrame::Frame(len) => {
                self.counts.rx_big += 1;
                self.counts.rx_bytes += len as u64;
                Rx::Big { len, sum_ok }
            }
            _ => {
                self.counts.rx_dropped += 1;
                Rx::Skipped
            }
        }
    }

    /// The buffers of a frame the device completed are no longer its: false when it never held
    /// one of them (the queue is out of step).
    fn claim(&mut self, pieces: &ena::io::Pieces) -> bool {
        for &n in pieces.buffers() {
            if !bit(&self.rx_out, usize::from(n)) {
                return false;
            }
            set(&mut self.rx_out, usize::from(n), false);
        }
        true
    }

    /// The frame of a `Rx::Big` went to a consumer.
    pub fn big_passed(&mut self) {
        self.counts.rx += 1;
    }

    /// The frame of a `Rx::Big` went nowhere (the tables drop it, or it is for the stack).
    pub fn big_dropped(&mut self) {
        self.counts.rx_dropped += 1;
    }

    /// A frame from `rx_take` went to a lane or to a consumer.
    pub fn passed(&mut self) {
        self.counts.rx += 1;
    }

    /// A frame from `rx_take` was dropped (the tables, or no room): its buffer goes back.
    pub fn dropped(&mut self, n: u16) {
        self.counts.rx_dropped += 1;
        self.rx_free(n);
    }

    /// A frame from `rx_take` was copied out for a consumer: its buffer goes back and the frame
    /// counts as received.
    pub fn consumed(&mut self, n: u16) {
        self.counts.rx += 1;
        self.rx_free(n);
    }

    /// Both doorbells. True when another step is due at once: completions the lane has room
    /// for, or work the stack left in its rings.
    pub fn bells(&mut self, lane: &Rings<'_>, pair: bool) -> bool {
        match self.io.as_mut() {
            Some(io) => {
                let (rx, tx) = if pair {
                    io.paired_bells()
                } else {
                    (io.rx_bell(), io.tx_bell())
                };
                if rx {
                    crate::profile::count(crate::profile::Counter::EndRxBell);
                }
                if tx {
                    crate::profile::count(crate::profile::Counter::EndTxBell);
                }
                if rx && tx && io.llq().is_some() {
                    crate::profile::count(crate::profile::Counter::BothBells);
                }
                RX_AHEAD > lane.rx_ready.len() && io.rx_ready()
                    || !lane.tx_sub.is_empty()
                    || !lane.rx_back.is_empty()
                    || !lane.tx_back.is_empty()
            }
            None => false,
        }
    }

    /// One step over `lane`: what the stack gave goes to the queues, the
    /// completions of sending free their buffers, buffers are lent, the frames
    /// of the wire go to the stack, and the doorbells ring.
    pub fn step(&mut self, lane: &Rings<'_>) -> Step {
        let mut out = Step::default();
        self.take_back(lane);
        for _ in 0..SWITCH_TX {
            let Some(word) = lane.tx_sub.pop() else {
                break;
            };
            let (n, len, _) = unpack_frame(word);
            self.submit(n, len, 0);
        }
        out.broken |= self.reclaim(|_| {});
        out.lent = self.lend(lane, TX_SHARE, 0);
        // The frames of the wire.
        let room = RX_AHEAD.saturating_sub(lane.rx_ready.len());
        let mut budget = SWITCH_RX.min(room);
        while budget > 0 {
            match self.rx_take() {
                Rx::Empty => break,
                Rx::Broken => {
                    out.broken = true;
                    break;
                }
                Rx::Skipped => budget -= 1,
                // The stack of the lane takes no frame of several buffers.
                Rx::Big { .. } => {
                    budget -= 1;
                    self.counts.rx_dropped += 1;
                }
                // Nor one longer than the frame its own MTU carries.
                Rx::Frame { n, len, .. } if len > frames::MAX_FRAME => {
                    budget -= 1;
                    self.dropped(n);
                }
                Rx::Frame { n, len, .. } => {
                    budget -= 1;
                    if lane.rx_ready.push(pack_frame(n, len as u16, false)) {
                        self.passed();
                        out.passed = true;
                    } else {
                        self.dropped(n);
                    }
                }
            }
        }
        out.more = self.bells(lane, false);
        out
    }

    /// The end of a run: lets the device interrupt for the next completion of
    /// receiving (the vector is masked after each one), then looks at the queue
    /// once more. True when a frame came in between and a step must follow: only with room
    /// in the lane for it (as in `bells`), since a full lane takes none and the step would
    /// spin empty; the stack wakes the switch when it has drained the lane.
    pub fn settle(&mut self, lane: &Rings<'_>) -> bool {
        match self.io.as_mut() {
            Some(io) => {
                io.unmask_rx();
                RX_AHEAD > lane.rx_ready.len() && io.rx_ready()
            }
            None => false,
        }
    }

    /// Whether a completion of receiving waits (a poll on a timer looks).
    pub fn rx_ready(&self) -> bool {
        self.io.as_ref().is_some_and(|io| io.rx_ready())
    }
}

/// A page, the unit of a window.
const PAGE: u64 = 4096;

/// The window that holds a part of MSI-X: the one over BAR 0 (`bar`), or those init gives in
/// the start data (`msix` over the table, `msixpba` over the pending bit array).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Holds {
    Bar,
    Msix,
    Pba,
}

/// Where the driver reaches the MSI-X table and the pending bit array: the window and the
/// offset in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsixPlaces {
    pub table: (Holds, u32),
    /// None where no window holds the array: its bits are left unread.
    pub pba: Option<(Holds, u32)>,
}

/// The places of the table and the pending bit array of `m` for `vectors` vectors, in windows
/// of `bar`, `msix` and `pba` bytes. The capability names the BAR and the offset of each; a
/// window of init over another BAR starts at the page of the offset (init's `resolve`). The
/// reason when the table cannot be reached.
pub fn msix_places(
    m: &pci::Msix,
    vectors: u16,
    bar: u64,
    msix: Option<u64>,
    pba: Option<u64>,
) -> Result<MsixPlaces, &'static str> {
    if m.vectors < vectors {
        return Err("the table has too few vectors");
    }
    // The deliberate break: the capability's offset is left aside.
    let offset = if cfg!(feature = "break-msix-offset") {
        0x2000
    } else {
        u64::from(m.offset)
    };
    let bytes = 16 * u64::from(vectors);
    let holds = |len: Option<u64>, at: u64, bytes: u64| len.is_some_and(|len| at + bytes <= len);
    let table = if m.bar == 0 && offset + bytes <= bar {
        (Holds::Bar, offset as u32)
    } else if holds(msix, offset % PAGE, bytes) {
        (Holds::Msix, (offset % PAGE) as u32)
    } else {
        return Err("no window holds the table");
    };
    let at = u64::from(m.pba_offset);
    let first = offset & !(PAGE - 1);
    let pba = if m.pba_bar == 0 && at + 8 <= bar {
        Some((Holds::Bar, at as u32))
    } else if m.pba_bar == m.bar && at >= first && holds(msix, at - first, 8) {
        Some((Holds::Msix, (at - first) as u32))
    } else if holds(pba, at % PAGE, 8) {
        Some((Holds::Pba, (at % PAGE) as u32))
    } else {
        None
    };
    Ok(MsixPlaces { table, pba })
}

/// The kernel's answer to the acknowledgement of a vector's interrupt
/// (`irq_ack` of an event of the MSI device): the ITS commands of the event
/// may not have run yet, and the acknowledgement says `WOULD_BLOCK` until they
/// have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ack {
    Done,
    NotYet,
    /// The binding is gone: nothing to wait for.
    Gone,
}

/// A vector of the pair as the switch thread keeps it: an interrupt came and
/// is not acknowledged yet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Vector {
    pending: bool,
    /// Interrupts counted, and acknowledgements that said not yet.
    pub fired: u64,
    pub not_yet: u64,
}

impl Vector {
    pub const fn new() -> Vector {
        Vector {
            pending: false,
            fired: 0,
            not_yet: 0,
        }
    }

    /// An interrupt of the vector came.
    pub fn interrupted(&mut self) {
        self.pending = true;
        self.fired += 1;
    }

    /// Whether an acknowledgement is owed (a retry on the next step, never a spin).
    pub fn owed(&self) -> bool {
        self.pending
    }

    /// The answer of an acknowledgement. True when the device's vector may be
    /// unmasked now: only after `Done`. After `NotYet` the acknowledgement stays
    /// owed for the next step.
    pub fn answered(&mut self, answer: Ack) -> bool {
        match answer {
            Ack::Done => {
                self.pending = false;
                true
            }
            Ack::NotYet if cfg!(feature = "break-would-block") => {
                self.pending = false;
                true
            }
            Ack::NotYet => {
                self.not_yet += 1;
                false
            }
            Ack::Gone => {
                self.pending = false;
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ena::device::Event;
    use ena::io::{BUFFER_LEN, IO_END};
    use ena::model::{Model, Scenario, region};
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;

    const MS: u64 = 1_000_000;
    const MSI: [Option<(u64, u32)>; 2] = [Some((0x0801_0040, 5)), Some((0x0801_0040, 6))];

    struct Lane {
        rx_ready: Spsc<256>,
        rx_back: Spsc<256>,
        tx_sub: Spsc<256>,
        tx_supply: Spsc<256>,
        tx_back: Spsc<256>,
        starved: AtomicBool,
    }

    impl Lane {
        fn new() -> Lane {
            Lane {
                rx_ready: Spsc::new(),
                rx_back: Spsc::new(),
                tx_sub: Spsc::new(),
                tx_supply: Spsc::new(),
                tx_back: Spsc::new(),
                starved: AtomicBool::new(false),
            }
        }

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

    struct Rig {
        model: Model,
        ena: ena::Ena<Model>,
        wire: Wire<Model>,
        lane: &'static Lane,
        bufs: Buffers,
    }

    fn arp(seed: u8) -> Vec<u8> {
        let mut f = vec![0u8; 60];
        f[..6].fill(0xFF);
        f[6..12].copy_from_slice(&[2, 0, 0, 0, 0, seed]);
        f[12..14].copy_from_slice(&[0x08, 0x06]);
        f[14..22].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
        f
    }

    fn rig() -> Rig {
        rig_with(|_| {})
    }

    fn rig_with(tune: impl FnOnce(&mut Scenario)) -> Rig {
        let mem = region(IO_END, 0x4_3000_0000);
        let mut scenario = Scenario::default();
        tune(&mut scenario);
        let model = Model::new(mem, 0, scenario);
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
        let wire = Wire::new(model.platform(), mem, bufs);
        let mut r = Rig {
            model,
            ena,
            wire,
            lane: Box::leak(Box::new(Lane::new())),
            bufs,
        };
        r.run(2_000);
        let info = r.ena.io_info().expect("up");
        r.wire.sync(2, info);
        assert!(r.wire.is_up());
        // The first step lends the buffers of sending.
        r.step();
        r
    }

    impl Rig {
        fn run(&mut self, ms: u64) {
            for _ in 0..ms {
                for _ in 0..200 {
                    if matches!(self.ena.poll(), Event::Idle) {
                        break;
                    }
                }
                self.model.advance(MS);
            }
        }

        fn step(&mut self) -> Step {
            self.wire.tick(self.model.now());
            self.wire.step(&self.lane.rings())
        }

        /// Frames of the stack: `n` submissions of an ARP frame in one step.
        fn send(&mut self, n: usize) {
            for _ in 0..n {
                let b = self.lane.tx_supply.pop().unwrap();
                self.buffer(b as u16)[HDR_LEN..HDR_LEN + 60].copy_from_slice(&arp(1));
                assert!(self.lane.tx_sub.push(pack_frame(b as u16, 60, false)));
            }
            self.step();
        }

        /// What the switch thread does each millisecond: the admin steps, a step of the wire and
        /// the watchdog. The milliseconds until the watchdog asked for a reset, at most `ms`.
        fn watch_for(&mut self, ms: u64, link_up: bool) -> Option<u64> {
            let hints = self.ena.info().tx_hints;
            for t in 1..=ms {
                self.run(1);
                self.step();
                if self.wire.watch(link_up, hints) {
                    return Some(t);
                }
            }
            None
        }

        /// The reset of the admin side that follows (`RESET_MISS_TX_CMPL`), in the epochs the
        /// service uses: odd while down, the next even one a fresh pair.
        fn reset_and_rebuild(&mut self, epoch: u32) {
            self.ena.request_reset(ena::regs::RESET_MISS_TX_CMPL);
            self.wire.sync(epoch, ena::io::Info::default());
            assert!(!self.wire.is_up());
            self.run(8_000);
            let info = self.ena.io_info().expect("up again");
            self.wire.sync(epoch + 1, info);
            assert!(self.wire.is_up());
        }

        fn buffer(&self, n: u16) -> &'static mut [u8] {
            // SAFETY: inside the buffers' block, nobody else touches it in the test.
            unsafe { virtio_net::rings::buffer_at(self.bufs.va, n) }
        }
    }

    fn llq_rig() -> Rig {
        rig_with(|s| {
            s.llq = true;
            s.llq_window = true;
        })
    }

    /// With the queue in the device the frames of the stack and a large frame go out as lines
    /// and arrive whole, their buffers come back, and the model finds nothing wrong (QEMU has no
    /// LLQ: the model of `lib/ena` is the device).
    #[test]
    fn frames_of_the_stack_and_a_large_frame_go_as_lines_when_the_queue_is_in_the_device() {
        let mut r = llq_rig();
        assert!(r.wire.llq_on());
        r.send(5);
        assert_eq!(r.model.sent_frames().len(), 5);
        assert!(r.model.sent_frames().iter().all(|f| f == &arp(1)));
        let mut done = 0;
        r.run(2);
        for _ in 0..4 {
            r.wire.reclaim(|_| done += 1);
            r.step();
        }
        // Four completions came in the step that rang the burst, one after it.
        assert!(done >= 1);
        assert_eq!(r.model.0.borrow().llq_rings, [4, 1]);
        // A frame of 1514 bytes: the first 96 are the header and the rest the body by address.
        let big: Vec<u8> = (0..1514).map(|i| (i % 251) as u8).collect();
        // The buffers lent to the stack come back to the pool for the frame.
        while let Some(b) = r.lane.tx_supply.pop() {
            r.wire.tx_release(b as u16);
        }
        assert_eq!(r.wire.submit_big(&big, 3), 1);
        r.wire.bells(&r.lane.rings(), false);
        assert_eq!(r.model.sent_frames().last().unwrap(), &big);
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    type Hook = Rc<RefCell<Option<Box<dyn FnOnce()>>>>;

    /// The platform of the test of the epoch: the model, the shared epoch word and a hook that
    /// runs once, at the `wmb` before the next doorbell (the point of a step where the
    /// descriptors are written and the doorbell is still ahead).
    #[derive(Clone)]
    struct Tap {
        model: Model,
        epoch: &'static Epoch,
        hook: Hook,
    }

    impl Platform for Tap {
        fn read32(&self, offset: u32) -> u32 {
            self.model.read32(offset)
        }

        fn write32(&self, offset: u32, value: u32) {
            self.model.write32(offset, value);
        }

        fn now_ns(&self) -> u64 {
            self.model.now_ns()
        }

        fn wmb(&self) {
            self.model.wmb();
            let hook = self.hook.borrow_mut().take();
            if let Some(hook) = hook {
                hook();
            }
        }

        fn log(&self, line: core::fmt::Arguments<'_>) {
            self.model.log(line);
        }

        fn msi(&self, vector: u16) -> Option<(u64, u32)> {
            self.model.msi(vector)
        }

        fn msix_control(&self, enable: bool, function_mask: bool) {
            self.model.msix_control(enable, function_mask);
        }

        fn io_state(&self, up: Option<&Info>) {
            self.model.io_state(up);
            match up {
                Some(_) => self.epoch.up(),
                None => self.epoch.down(),
            }
        }

        fn io_quiet(&self) -> bool {
            self.epoch.quiet()
        }
    }

    /// The admin side runs for `ms` milliseconds of the model's time.
    fn admin_runs(ena: &RefCell<ena::Ena<Tap>>, model: &Model, ms: u64) {
        for _ in 0..ms {
            for _ in 0..200 {
                if matches!(ena.borrow_mut().poll(), Event::Idle) {
                    break;
                }
            }
            model.advance(MS);
        }
    }

    #[test]
    fn a_reset_waits_for_the_step_the_budget_cut() {
        let mem = region(IO_END, 0x4_3000_0000);
        let model = Model::new(mem, 0, Scenario::default());
        let buffers = region(512 * BUFFER_LEN, 0x4_3200_0000);
        model.add_region(buffers);
        model.set_vectors(MSI);
        let bufs = Buffers {
            va: buffers.va,
            pa: buffers.pa,
            count: 512,
        };
        let epoch: &'static Epoch = Box::leak(Box::new(Epoch::new()));
        let hook: Hook = Rc::new(RefCell::new(None));
        let tap = Tap {
            model: model.platform(),
            epoch,
            hook: hook.clone(),
        };
        // SAFETY: the region is the model's heap block, which lives on.
        let mut open = unsafe { ena::Ena::open(tap.clone(), mem, 0) }.unwrap();
        open.set_data_path(bufs, Some(ena::model::MSIX_TABLE))
            .unwrap();
        let ena = Rc::new(RefCell::new(open));
        let mut wire = Wire::new(tap, mem, bufs);
        let lane: &'static Lane = Box::leak(Box::new(Lane::new()));
        admin_runs(&ena, &model, 2_000);
        let up = epoch.now();
        assert_eq!(up % 2, 0, "the pair is up");
        let step = |wire: &mut Wire<Tap>| {
            wire.follow(epoch, || ena.borrow().io_info().unwrap_or_default());
            wire.tick(model.now());
            wire.step(&lane.rings());
        };
        let send = |wire: &mut Wire<Tap>, n: usize, seed: u8| {
            for _ in 0..n {
                let b = lane.tx_supply.pop().unwrap();
                // SAFETY: a buffer of sending the pool lent, which nothing else touches here.
                let buffer = unsafe { virtio_net::rings::buffer_at(bufs.va, b as u16) };
                buffer[HDR_LEN..HDR_LEN + 60].copy_from_slice(&arp(seed));
                assert!(lane.tx_sub.push(pack_frame(b as u16, 60, false)));
            }
            let _ = wire;
        };
        // The first step lends the buffers of sending; one frame goes and comes back, so the
        // tail of sending is not 0.
        step(&mut wire);
        assert!(wire.is_up());
        send(&mut wire, 1, 1);
        step(&mut wire);
        admin_runs(&ena, &model, 2);
        step(&mut wire);
        assert_eq!(model.sent_frames().len(), 1);
        // Three frames are queued; the budget of the switch thread ends inside the step, at the
        // barrier before the doorbell, and the admin side runs for 20 ms (more than the
        // window at the low level and more than a reset of the model).
        send(&mut wire, 3, 2);
        let seen_in_step = Rc::new(Cell::new(false));
        let resets_before = model.resets();
        {
            let ena = ena.clone();
            let model = model.clone();
            let seen = seen_in_step.clone();
            let before = resets_before.clone();
            *hook.borrow_mut() = Some(Box::new(move || {
                ena.borrow_mut()
                    .request_reset(ena::regs::RESET_MISS_TX_CMPL);
                admin_runs(&ena, &model, 20);
                assert_eq!(
                    model.resets(),
                    before,
                    "the admin side reset the device under a step of the old pair"
                );
                assert_eq!(model.io_states().last(), Some(&false));
                assert!(!ena.borrow().is_up());
                // SAFETY: the model's heap block, read by this thread only.
                let sq = unsafe {
                    core::slice::from_raw_parts((mem.va + ena::io::TX_SQ_AT) as *const u8, 256)
                };
                assert!(
                    sq.iter().any(|&b| b != 0),
                    "the descriptors of the step are still in the queue"
                );
                seen.set(true);
            }));
        }
        step(&mut wire);
        assert!(seen_in_step.get(), "the hook ran inside the step");
        model.advance(MS);
        assert!(model.violations().is_empty(), "{:?}", model.violations());
        assert_eq!(model.resets(), resets_before);
        assert_eq!(
            model.sent_frames().len(),
            4,
            "the old pair sent the step's frames"
        );
        // The next step confirms the odd epoch; the admin side goes on and makes a new pair.
        step(&mut wire);
        assert!(!wire.is_up());
        assert!(epoch.quiet());
        admin_runs(&ena, &model, 8_000);
        step(&mut wire);
        assert!(wire.is_up());
        assert_eq!(wire.epoch(), up + 2);
        let mut resets = resets_before.clone();
        resets.push(ena::regs::RESET_MISS_TX_CMPL);
        assert_eq!(model.resets(), resets);
        assert!(model.violations().is_empty(), "{:?}", model.violations());
        let before = model.sent_frames().len();
        send(&mut wire, 1, 9);
        step(&mut wire);
        admin_runs(&ena, &model, 2);
        assert_eq!(model.sent_frames().len(), before + 1);
        assert_eq!(model.sent_frames().last().unwrap()[..60], arp(9)[..]);
    }

    #[test]
    fn a_frame_from_the_wire_reaches_the_lane_with_its_bytes_and_the_buffer_comes_back() {
        let mut r = rig();
        let f = arp(7);
        assert!(r.model.inject(&f));
        let s = r.step();
        assert!(s.passed && !s.broken);
        let (n, len, sum) = unpack_frame(r.lane.rx_ready.pop().unwrap());
        assert_eq!((usize::from(len), sum), (60, false));
        assert_eq!(&r.buffer(n)[HDR_LEN..HDR_LEN + 60], &f[..]);
        // The stack gives the buffer back, and it is in the queue again.
        r.lane.rx_back.push(u32::from(n));
        r.step();
        assert!(r.model.inject(&f), "the buffer is the device's again");
        assert_eq!(r.wire.counts().doubles, 0);
    }

    #[test]
    fn six_hundred_frames_both_ways_go_through_two_wraps_of_each_queue() {
        let mut r = rig();
        for i in 0..600u32 {
            let f = arp(i as u8);
            assert!(r.model.inject(&f), "frame {i}");
            r.step();
            let word = r.lane.rx_ready.pop().expect("a frame");
            let (n, len, _) = unpack_frame(word);
            assert_eq!(&r.buffer(n)[HDR_LEN..HDR_LEN + usize::from(len)], &f[..]);
            r.lane.rx_back.push(u32::from(n));
            // A frame to send: a buffer the switch lent.
            let b = r.lane.tx_supply.pop().expect("a buffer of sending");
            assert!(b as usize >= 256);
            r.buffer(b as u16)[HDR_LEN..HDR_LEN + 60].copy_from_slice(&f);
            r.lane.tx_sub.push(pack_frame(b as u16, 60, false));
            r.step();
            r.step();
            assert_eq!(r.model.sent_frames().last().unwrap(), &f, "frame {i}");
        }
        assert_eq!(r.model.violations(), Vec::<String>::new());
        let c = r.wire.counts();
        assert_eq!((c.rx, c.tx, c.tx_dropped, c.rx_dropped), (600, 600, 0, 0));
        // The pool is whole again: all 256 buffers of sending are lent or free.
        assert_eq!(r.lane.tx_supply.len(), 256);
    }

    #[test]
    fn the_stack_that_ran_out_of_buffers_is_told_when_some_are_lent() {
        let mut r = rig();
        r.step();
        while r.lane.tx_supply.pop().is_some() {}
        r.lane.starved.store(true, Ordering::SeqCst);
        let b = 300;
        r.lane.tx_back.push(b);
        let s = r.step();
        assert!(s.lent);
    }

    #[test]
    fn one_step_makes_at_most_four_register_writes() {
        let mut r = rig();
        for i in 0..8 {
            r.model.inject(&arp(i));
        }
        for _ in 0..16 {
            let b = r.lane.tx_supply.pop().unwrap();
            r.buffer(b as u16)[HDR_LEN..HDR_LEN + 60].copy_from_slice(&arp(1));
            r.lane.tx_sub.push(pack_frame(b as u16, 60, false));
        }
        let before = r.model.0.borrow().reg_writes;
        let s = r.step();
        let after = r.model.0.borrow().reg_writes;
        assert!(s.passed);
        assert!(
            after - before <= ACCESSES_PER_STEP as u32,
            "{} writes",
            after - before
        );
        assert_eq!(r.model.0.borrow().reg_reads, r.model.0.borrow().reg_reads);
    }

    #[test]
    fn a_frame_the_lane_has_no_room_for_is_dropped_and_its_buffer_goes_back() {
        let mut r = rig();
        for i in 0..40u8 {
            r.model.inject(&arp(i));
        }
        for _ in 0..8 {
            r.step();
        }
        // The lane holds RX_AHEAD and no more.
        assert_eq!(r.lane.rx_ready.len(), RX_AHEAD);
        // Taking them all out lets the rest in.
        while let Some(w) = r.lane.rx_ready.pop() {
            r.lane.rx_back.push(w & 0xFFFF);
        }
        for _ in 0..8 {
            r.step();
        }
        assert_eq!(r.lane.rx_ready.len(), 40 - RX_AHEAD);
    }

    #[test]
    fn settle_asks_for_no_step_while_the_lane_is_full() {
        let mut r = rig();
        for i in 0..40u8 {
            r.model.inject(&arp(i));
        }
        for _ in 0..8 {
            r.step();
        }
        assert_eq!(r.lane.rx_ready.len(), RX_AHEAD);
        assert!(r.wire.rx_ready(), "completions wait");
        assert!(
            !r.wire.settle(&r.lane.rings()),
            "a full lane takes none: no empty step"
        );
        r.lane.rx_ready.pop();
        assert!(r.wire.settle(&r.lane.rings()), "room again: a step");
    }

    #[test]
    fn a_send_completion_that_spends_the_message_leaves_the_receive_side_to_wake() {
        // A device whose queue of sending interrupts on the pair's vector (a c6gn).
        let mut r = rig_with(|s| s.refuse_polling_cq = Some(ena::admin::UNKNOWN_ERROR));
        let pair = |r: &Rig| r.model.fired().iter().filter(|f| f.1 == 6).count();
        assert!(!r.wire.settle(&r.lane.rings()));
        r.send(1);
        assert_eq!(pair(&r), 1, "the completion of sending raises the vector");
        r.model.inject(&arp(1));
        assert_eq!(pair(&r), 1, "masked: the frame brings no message");
        assert!(
            r.wire.settle(&r.lane.rings()),
            "the look after the unmask finds the frame"
        );
        r.step();
        r.lane.rx_ready.pop();
        assert!(!r.wire.settle(&r.lane.rings()));
        r.model.inject(&arp(2));
        assert_eq!(pair(&r), 2, "unmasked, the next frame raises the vector");
    }

    #[test]
    fn a_reset_takes_the_buffers_of_sending_back_and_regives_the_ones_of_receiving() {
        let mut r = rig();
        // Two frames of the stack are in the device's queue, one buffer of
        // receiving is with the stack.
        for _ in 0..2 {
            let b = r.lane.tx_supply.pop().unwrap();
            r.buffer(b as u16)[HDR_LEN..HDR_LEN + 60].copy_from_slice(&arp(1));
            r.lane.tx_sub.push(pack_frame(b as u16, 60, false));
        }
        r.model.inject(&arp(3));
        // The frame of the wire is taken (the stack holds its buffer); the two of
        // sending are submitted, and the model does not complete them in time.
        r.step();
        let held = unpack_frame(r.lane.rx_ready.pop().unwrap()).0;
        let in_flight = r.wire.counts().tx;
        assert_eq!(in_flight, 2);
        // The admin side starts a reset.
        r.wire.sync(3, ena::io::Info::default());
        assert!(!r.wire.is_up());
        let s = r.step();
        assert!(!s.passed);
        let free_before = r.lane.tx_supply.len();
        // A frame of the stack while the pair is down goes nowhere, and its
        // buffer is the pool's again.
        let b = r.lane.tx_supply.pop().unwrap();
        r.lane.tx_sub.push(pack_frame(b as u16, 60, false));
        r.step();
        assert_eq!(r.wire.counts().tx_dropped, 1);
        assert_eq!(
            r.lane.tx_supply.len(),
            free_before,
            "the pool lends it again"
        );
        // The reset ends: a fresh pair, over the same buffers.
        r.run(3_000);
        r.ena.request_reset(ena::regs::RESET_NORMAL);
        r.run(5_000);
        let info = r.ena.io_info().expect("up again");
        r.wire.sync(4, info);
        assert!(r.wire.is_up());
        assert_eq!(r.wire.counts().builds, 2);
        // 255 buffers of receiving are in the queue (the stack holds one).
        let mut taken = 0;
        while r.model.inject(&arp(taken as u8)) {
            taken += 1;
            if taken > 300 {
                break;
            }
        }
        assert_eq!(taken, 255);
        // The buffers the first pair held in flight went back to the pool.
        r.step();
        assert_eq!(r.lane.tx_supply.len(), 256);
        r.lane.rx_back.push(u32::from(held));
        r.step();
        assert!(
            r.model.inject(&arp(9)),
            "the stack's buffer joined the queue"
        );
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    /// The device's hint is 2000 ms with a threshold of 4: the watchdog notices a stuck queue
    /// within the hint and the cover of the table, the reset cures it, and frames flow again.
    #[test]
    fn a_stuck_queue_is_reset_by_the_watchdog_and_the_frames_flow_again() {
        let mut r = rig_with(|s| {
            s.hint_missing_tx_ms = 2_000;
            s.hint_missing_tx_count = 4;
        });
        // One frame goes through, then the device holds the completions of the next six.
        r.send(1);
        r.run(5);
        r.step();
        assert_eq!(r.model.sent_frames().len(), 1);
        r.model.set(|s| s.lose_tx_completions = true);
        r.send(6);
        assert_eq!(r.model.held(), 6);
        let cover = (256 / ena::txwd::ENTRIES_PER_CHECK) as u64 * 100 + 100;
        let at = r
            .watch_for(2_000 + cover + 200, true)
            .expect("the watchdog asks for a reset");
        assert!(at >= 2_000, "not before the hint: {at} ms");
        assert!(
            at <= 2_000 + cover,
            "within the hint and the cover: {at} ms"
        );
        assert_eq!(r.wire.counts().tx_resets, 1);
        assert_eq!(r.wire.counts().tx_missing, 6);
        // Asked once: no second request in the next checks (it is made again after ten).
        assert_eq!(r.watch_for(800, true), None);
        r.reset_and_rebuild(3);
        assert_eq!(
            r.ena.resets().by_reason[ena::regs::RESET_MISS_TX_CMPL as usize],
            1
        );
        // The buffers of the stuck frames went back to the pool; traffic flows.
        r.step();
        assert_eq!(r.lane.tx_supply.len(), 256);
        let before = r.model.sent_frames().len();
        r.send(3);
        r.run(5);
        r.step();
        assert_eq!(r.model.sent_frames().len(), before + 3);
        assert_eq!(r.wire.counts().tx_late, 0);
        assert_eq!(r.watch_for(10_000, true), None, "no further reset");
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    #[test]
    fn one_late_completion_is_counted_and_asks_for_no_reset() {
        let mut r = rig_with(|s| {
            s.hint_missing_tx_ms = 2_000;
            s.hint_missing_tx_count = 4;
        });
        r.model.set(|s| s.lose_tx_completions = true);
        r.send(1);
        assert_eq!(
            r.watch_for(3_000, true),
            None,
            "one missing is below the threshold"
        );
        assert_eq!(r.wire.counts().tx_missing, 1);
        r.model.release_held();
        r.step();
        let c = r.wire.counts();
        assert_eq!((c.tx_late, c.tx_resets), (1, 0));
        assert_eq!(
            r.lane.tx_supply.len(),
            256,
            "the buffer is the pool's again"
        );
        assert_eq!(r.watch_for(5_000, true), None);
    }

    #[test]
    fn a_device_without_a_hint_gets_the_default_timeout_and_a_hint_of_all_ones_turns_it_off() {
        let mut r = rig_with(|s| {
            s.hint_missing_tx_ms = 0;
            s.hint_missing_tx_count = 1;
        });
        r.model.set(|s| s.lose_tx_completions = true);
        r.send(3);
        let at = r.watch_for(6_000, true).expect("the default of 5 s");
        assert!((5_000..=5_600).contains(&at), "{at}");
        let mut r = rig_with(|s| {
            s.hint_missing_tx_ms = ena::txwd::NO_TIMEOUT;
            s.hint_missing_tx_count = 1;
        });
        r.model.set(|s| s.lose_tx_completions = true);
        r.send(3);
        assert_eq!(r.watch_for(20_000, true), None);
        assert_eq!(r.wire.counts().tx_missing, 0);
    }

    #[test]
    fn a_link_that_is_down_is_no_missing_completion_and_a_refused_frame_has_no_stamp() {
        let mut r = rig_with(|s| {
            s.hint_missing_tx_ms = 2_000;
            s.hint_missing_tx_count = 1;
        });
        r.model.set(|s| s.lose_tx_completions = true);
        r.send(3);
        assert_eq!(r.watch_for(10_000, false), None, "the link is down");
        assert_eq!(r.wire.counts().tx_missing, 0);
        // The link comes back: the stamps were renewed, nothing is old.
        assert_eq!(r.watch_for(1_500, true), None);
        assert!(r.watch_for(2_500, true).is_some(), "and then it is");
        // A pair that is down takes no frame: no stamp, nothing to miss.
        let mut r = rig_with(|s| {
            s.hint_missing_tx_ms = 100;
            s.hint_missing_tx_count = 1;
        });
        r.wire.sync(3, ena::io::Info::default());
        let b = r.lane.tx_supply.pop().unwrap();
        assert!(!r.wire.submit(b as u16, 60, 0));
        assert_eq!(r.wire.counts().tx_dropped, 1);
        r.wire.sync(4, r.ena.io_info().unwrap());
        assert_eq!(r.watch_for(5_000, true), None);
        assert_eq!(r.wire.counts().tx_missing, 0);
    }

    /// Steps every millisecond without the watchdog: the thread runs and finds nothing to reap.
    fn idle_for(r: &mut Rig, ms: u64) {
        for _ in 0..ms {
            r.run(1);
            r.step();
        }
    }

    #[test]
    fn a_full_reclaim_defers_the_check_because_more_completions_may_wait() {
        let mut r = rig_with(|s| {
            s.hint_missing_tx_ms = 2_000;
            s.hint_missing_tx_count = 1;
        });
        r.model.set(|s| s.lose_tx_completions = true);
        r.send(20);
        idle_for(&mut r, 3_000);
        let hints = r.ena.info().tx_hints;
        // The device completes all twenty at once; a step takes sixteen of them.
        r.model.release_held();
        r.run(1);
        r.step();
        assert_eq!(
            r.lane.tx_supply.len(),
            256 - 4,
            "sixteen came back, four wait"
        );
        assert!(!r.wire.watch(true, hints), "no check: the reclaim was full");
        assert_eq!(r.wire.counts().tx_missing, 0);
        // The next step takes the last four; the table is empty and nothing is missing.
        r.run(1);
        r.step();
        assert!(!r.wire.watch(true, hints));
        assert_eq!(
            (r.wire.counts().tx_missing, r.wire.counts().tx_resets),
            (0, 0)
        );
    }

    #[test]
    fn a_long_gap_between_steps_stamps_the_table_again_and_counts_nothing() {
        let mut r = rig_with(|s| {
            s.hint_missing_tx_ms = 2_000;
            s.hint_missing_tx_count = 1;
        });
        r.model.set(|s| s.lose_tx_completions = true);
        r.send(3);
        idle_for(&mut r, 3_000);
        // The thread is away for ten seconds.
        r.run(10_000);
        r.step();
        let hints = r.ena.info().tx_hints;
        assert!(!r.wire.watch(true, hints), "the gap restamps");
        assert_eq!(r.wire.counts().tx_missing, 0);
        // The frames really are stuck: they count a timeout after the new stamps.
        assert!(r.watch_for(3_000, true).is_some());
        assert_eq!(r.wire.counts().tx_missing, 3);
    }

    /// The thread is away for longer than the timeout before every check, and nothing
    /// completes: one new stamp, then the frames age. Fails under `break-txwd-restamp-always`.
    #[test]
    fn repeated_gaps_do_not_hide_a_stuck_queue() {
        let mut r = rig_with(|s| {
            s.hint_missing_tx_ms = 2_000;
            s.hint_missing_tx_count = 1;
        });
        r.model.set(|s| s.lose_tx_completions = true);
        r.send(3);
        let hints = r.ena.info().tx_hints;
        let reset = (0..12).find(|_| {
            r.run(3_000);
            r.step();
            r.wire.watch(true, hints)
        });
        assert!(reset.is_some(), "the gaps hid a stuck queue");
        assert_eq!(r.wire.counts().tx_resets, 1);
    }

    /// The order of a step and the check after a gap: completions that waited through it are
    /// reaped first, more of them than one step takes, so none counts as missing. It holds
    /// with no new stamps too.
    #[test]
    fn completions_that_waited_through_a_gap_are_reaped_before_the_check() {
        let mut r = rig_with(|s| {
            s.hint_missing_tx_ms = 2_000;
            s.hint_missing_tx_count = 1;
        });
        let hints = r.ena.info().tx_hints;
        for n in [3, 20, 1, 40, 0, 0, 5, 3, 3, 3] {
            r.send(n);
            r.run(3_000);
            r.step();
            assert!(!r.wire.watch(true, hints), "a reset after {n} frames");
        }
        assert_eq!(
            (r.wire.counts().tx_missing, r.wire.counts().tx_resets),
            (0, 0)
        );
    }

    /// A completion between two gaps allows a new stamp: a lone lost frame in a flowing queue
    /// stays young.
    #[test]
    fn a_completion_allows_the_next_gap_to_stamp_again() {
        let mut r = rig_with(|s| {
            s.hint_missing_tx_ms = 2_000;
            s.hint_missing_tx_count = 1;
        });
        r.model.set(|s| s.lose_tx_completions = true);
        r.send(3);
        r.model.set(|s| s.lose_tx_completions = false);
        let hints = r.ena.info().tx_hints;
        for _ in 0..10 {
            r.send(1);
            r.run(3_000);
            r.step();
            assert!(!r.wire.watch(true, hints), "a reset in a flowing queue");
        }
        assert_eq!(r.wire.counts().tx_missing, 0);
    }

    /// Sends three frames whose completions are late, is away for longer than the timeout and
    /// checks for four windows of the table: the gap gives the frames their new stamp.
    fn a_gap_over_late_frames_stamps_them(r: &mut Rig) {
        let hints = r.ena.info().tx_hints;
        r.model.set(|s| s.lose_tx_completions = true);
        r.send(3);
        r.run(3_000);
        r.step();
        assert!(!r.wire.watch(true, hints), "no new stamp after the gap");
        assert_eq!(r.watch_for(800, true), None, "no new stamp after the gap");
        assert_eq!(r.wire.counts().tx_missing, 0);
    }

    #[test]
    fn a_gap_on_an_idle_queue_leaves_the_new_stamp_for_the_next() {
        let mut r = rig_with(|s| {
            s.hint_missing_tx_ms = 2_000;
            s.hint_missing_tx_count = 1;
        });
        r.run(3_000);
        r.step();
        assert!(!r.wire.watch(true, r.ena.info().tx_hints));
        a_gap_over_late_frames_stamps_them(&mut r);
    }

    #[test]
    fn the_first_step_of_a_fresh_pair_leaves_the_new_stamp_for_the_next_gap() {
        let mut r = rig_with(|s| {
            s.hint_missing_tx_ms = 2_000;
            s.hint_missing_tx_count = 1;
        });
        // The reset takes longer than the timeout.
        r.reset_and_rebuild(3);
        r.step();
        assert!(!r.wire.watch(true, r.ena.info().tx_hints));
        a_gap_over_late_frames_stamps_them(&mut r);
    }

    #[test]
    fn a_fresh_pair_may_be_stamped_again() {
        let mut r = rig_with(|s| {
            s.hint_missing_tx_ms = 2_000;
            s.hint_missing_tx_count = 1;
        });
        a_gap_over_late_frames_stamps_them(&mut r);
        // No completion was reaped before the reset.
        r.reset_and_rebuild(3);
        a_gap_over_late_frames_stamps_them(&mut r);
    }

    #[test]
    fn one_stuck_frame_and_no_completion_resets_after_two_timeouts_and_a_flowing_queue_does_not() {
        let mut r = rig_with(|s| s.hint_missing_tx_ms = 2_000);
        r.model.set(|s| s.lose_tx_completions = true);
        r.send(1);
        let at = r.watch_for(6_000, true).expect("the stall rule");
        assert!((4_000..=4_000 + 600).contains(&at), "{at} ms");
        assert_eq!(r.wire.counts().tx_missing, 1);
        // The same frame while other frames keep completing: counted, no reset.
        let mut r = rig_with(|s| s.hint_missing_tx_ms = 2_000);
        r.model.set(|s| s.lose_tx_completions = true);
        r.send(1);
        r.model.set(|s| s.lose_tx_completions = false);
        let hints = r.ena.info().tx_hints;
        for t in 0..10_000u64 {
            r.run(1);
            if t % 50 == 0 {
                r.send(1);
            }
            r.step();
            assert!(!r.wire.watch(true, hints), "no reset at {t} ms");
        }
        assert_eq!(r.wire.counts().tx_missing, 1);
    }

    #[test]
    fn a_request_for_a_reset_of_an_earlier_pair_is_dropped() {
        let word = pack_ask(4, ena::regs::RESET_MISS_TX_CMPL);
        assert_eq!(unpack_ask(word, 4), Some(ena::regs::RESET_MISS_TX_CMPL));
        // The device was reset since (epochs 5 and 6): the request is stale.
        assert_eq!(unpack_ask(word, 5), None);
        assert_eq!(unpack_ask(word, 6), None);
        assert_eq!(unpack_ask(0, 0), None, "no request");
        assert_eq!(
            unpack_ask(pack_ask(2, 0), 2),
            Some(0),
            "reason 0 is a reason"
        );
    }

    #[test]
    fn a_buffer_given_back_twice_is_counted_and_not_queued_twice() {
        let mut r = rig();
        r.model.inject(&arp(1));
        r.step();
        let n = unpack_frame(r.lane.rx_ready.pop().unwrap()).0;
        r.lane.rx_back.push(u32::from(n));
        r.lane.rx_back.push(u32::from(n));
        r.step();
        assert_eq!(r.wire.counts().doubles, 1);
    }

    #[test]
    fn a_frame_whose_last_descriptor_has_not_come_waits_and_is_not_passed() {
        let mut r = rig();
        r.model.inject(&arp(1));
        // The completion says the frame is not the last of its descriptors.
        let at = r.model_cq_status_at(0);
        // SAFETY: the first entry of the completion queue in the model's block.
        unsafe {
            let w = core::ptr::read(at as *const u32);
            core::ptr::write(at as *mut u32, w & !ena::io::RX_STATUS_LAST);
        }
        let s = r.step();
        assert!(!s.passed);
        assert_eq!(r.wire.counts().rx_dropped, 0);
        assert_eq!(r.wire.counts().rx, 0);
    }

    impl Rig {
        fn model_cq_status_at(&self, slot: usize) -> usize {
            self.ena_mem_va() + ena::io::RX_CQ_AT + slot * ena::io::RX_CDESC
        }

        fn ena_mem_va(&self) -> usize {
            self.wire.mem.va
        }
    }

    #[test]
    fn the_acknowledgement_that_would_block_is_retried_and_the_vector_not_unmasked() {
        let mut v = Vector::new();
        v.interrupted();
        assert!(v.owed());
        assert!(
            !v.answered(Ack::NotYet),
            "no unmask before the mapping is done"
        );
        assert!(v.owed(), "the acknowledgement stays owed");
        assert!(!v.answered(Ack::NotYet));
        assert_eq!(v.not_yet, 2);
        assert!(v.answered(Ack::Done));
        assert!(!v.owed());
        v.interrupted();
        assert!(!v.answered(Ack::Gone));
        assert!(!v.owed());
        assert_eq!((v.fired, v.not_yet), (2, 2));
    }

    fn msix(bar: u8, offset: u32, vectors: u16) -> pci::Msix {
        pci::Msix {
            at: 0x70,
            vectors,
            bar,
            offset,
            pba_bar: bar,
            pba_offset: 0x3000,
        }
    }

    /// The capability lines of the consoles (vectors, BAR, table, pending bit array) and the
    /// windows init gives for them: t4g and c6g keep both in BAR 0; c6gn.xlarge keeps them in
    /// BAR 1, two pages apart.
    #[test]
    fn the_places_of_msix_follow_the_capability() {
        let t4g = msix(0, 0x2000, 9);
        assert_eq!(
            msix_places(&t4g, 2, 0x4000, None, None),
            Ok(MsixPlaces {
                table: (Holds::Bar, 0x2000),
                pba: Some((Holds::Bar, 0x3000)),
            })
        );
        let c6gn = pci::Msix {
            pba_offset: 0x1f00,
            ..msix(1, 0x0, 8)
        };
        assert_eq!(
            msix_places(&c6gn, 2, 0x2000, Some(0x1000), Some(0x1000)),
            Ok(MsixPlaces {
                table: (Holds::Msix, 0),
                pba: Some((Holds::Pba, 0xf00)),
            })
        );
        // A missing window over the array costs its reading alone.
        assert_eq!(
            msix_places(&c6gn, 2, 0x2000, Some(0x1000), None).map(|p| p.pba),
            Ok(None)
        );
        // No window over BAR 1, or a short one: the table is out of reach.
        assert!(msix_places(&c6gn, 2, 0x2000, None, None).is_err());
        assert!(msix_places(&c6gn, 2, 0x2000, Some(16), None).is_err());
        // A table and its array in one page of another BAR, and one vector only.
        let one_page = pci::Msix {
            pba_offset: 0x800,
            ..msix(2, 0x0, 4)
        };
        assert_eq!(
            msix_places(&one_page, 2, 0x4000, Some(0x1000), None).map(|p| p.pba),
            Ok(Some((Holds::Msix, 0x800)))
        );
        assert!(msix_places(&msix(0, 0x2000, 1), 2, 0x4000, None, None).is_err());
    }

    /// The driver writes where the capability says. Fails under `break-msix-offset`.
    #[test]
    fn the_table_is_taken_at_the_offset_of_the_capability() {
        assert_eq!(
            msix_places(&msix(0, 0x1000, 9), 2, 0x4000, None, None).map(|p| p.table),
            Ok((Holds::Bar, 0x1000))
        );
    }

    #[test]
    fn settle_unmasks_the_vector_and_finds_a_frame_that_came_in_between() {
        let mut r = rig();
        r.model.inject(&arp(1));
        assert!(
            r.wire.settle(&r.lane.rings()),
            "a frame waits: another step"
        );
        r.step();
        r.lane.rx_ready.pop();
        assert!(!r.wire.settle(&r.lane.rings()));
        assert!(r.model.fired().iter().filter(|f| f.1 == 6).count() <= 1);
        r.model.inject(&arp(2));
        assert_eq!(
            r.model.fired().iter().filter(|f| f.1 == 6).count(),
            1,
            "unmasked, the next frame raises the vector"
        );
    }
}
