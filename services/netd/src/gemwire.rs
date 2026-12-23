// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The wire of the switch when the device is the Ethernet controller of the RP1 of the Raspberry
//! Pi 5 (stafeto#1230): the two rings of `gem::ring` between the controller and the rings of the
//! stack's lane (`switch::INNER.lanes`), with the books of the buffers. The same place in the
//! service as `enawire` has for the ENA, without its epochs: a restart of the path after a fault
//! (`restart`) is made by the switch thread itself, between two of its steps.
//!
//! The buffers are the object `net`: 512 of `BUFFER_LEN` bytes, 0 to 255 for receiving and 256 to
//! 511 for sending, a frame lying `HDR_LEN` bytes into its buffer (the header stays zero). A
//! buffer of receiving is the controller's from `rx_give` until its frame is taken, then the
//! stack's until it comes back through `rx_back`; a buffer of sending is the pool's, lent to the
//! stack, the controller's from `tx_push` until its completion. The cache maintenance of every
//! hand-over is the ring library's (`gem::ring`).
//!
//! One step makes at most `SWITCH_BACK` buffers of each kind given back, `SWITCH_TX` frames put
//! on the ring, `RECLAIM_STEP` completions taken and `SWITCH_RX` frames received.

use crate::enawire::Rings as Lane;
use crate::frames::{self, BUFFER_LEN, HDR_LEN, MAX_FRAME, RxFrame};
use crate::ring::{RECLAIM_STEP, RX_AHEAD, SWITCH_BACK, SWITCH_RX, SWITCH_TX, TX_SHARE};
use crate::spsc::{pack_frame, unpack_frame};
use core::sync::atomic::Ordering;
use gem::ring::{Mem, Rings};
use virtio_net::books::{BUFFERS, RX_BUFFERS, TxBook};

/// The counters of the wire since the start.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub rx: u64,
    pub tx: u64,
    /// Frames dropped on the way in: not whole, too short, too long, martian, or no room in the
    /// lane.
    pub rx_dropped: u64,
    /// Frames of the stack that went nowhere (not a buffer of sending, or a length the ring
    /// refuses).
    pub tx_dropped: u64,
    /// Frames the controller reported as not sent.
    pub tx_failed: u64,
    /// Frames of sending the controller finished, sent or not.
    pub tx_done: u64,
    /// Buffers given back twice, the stack's mistake.
    pub doubles: u64,
}

/// What a step did, for the switch thread's decisions after it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Out {
    /// Frames were put in the ring of the stack: wake it.
    pub passed: bool,
    /// Buffers of sending were lent to a stack that was out of them: wake it.
    pub lent: bool,
    /// Another step follows at once.
    pub more: bool,
    /// Frames went on the sending ring: the controller must be told (STARTTX).
    pub started: bool,
    /// The controller reported a frame as not sent: it has stopped sending.
    pub failed: bool,
}

pub struct GemWire {
    ring: Rings,
    book: TxBook,
    /// The address of buffer 0 in this process.
    net: usize,
    /// The buffers of receiving the stack holds.
    held: [u64; RX_BUFFERS / 64],
    counts: Counts,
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

impl GemWire {
    /// The wire over `ring`, whose receive slots were all given (`gem::up::bring_up`), and the
    /// buffers at `net` in this process.
    pub fn new(ring: Rings, net: usize) -> GemWire {
        GemWire {
            ring,
            book: TxBook::new(),
            net,
            held: [0; RX_BUFFERS / 64],
            counts: Counts::default(),
        }
    }

    pub fn counts(&self) -> Counts {
        self.counts
    }

    /// Whether a frame waits on the receive ring.
    pub fn frames_waiting(&self, mem: &mut impl Mem) -> bool {
        self.ring.rx_pending(mem)
    }

    /// The frames of sending the controller has not finished.
    pub fn tx_pending(&self) -> usize {
        self.ring.tx_pending()
    }

    /// Restarts the path: the frames of sending still on the ring are lost and their buffers go
    /// back to the pool, then `again` writes the rings anew with the buffers of receiving the
    /// stack does not hold. Frames that waited on the receive ring are lost with it.
    pub fn restart<M: Mem, E>(
        &mut self,
        mem: &mut M,
        again: impl FnOnce(&mut M, &mut Rings, &mut dyn Iterator<Item = u16>) -> Result<(), E>,
    ) -> Result<(), E> {
        while let Some(n) = self.ring.tx_abandon() {
            self.book.release(n);
            self.counts.tx_failed += 1;
        }
        let held = self.held;
        let mut free = (0..RX_BUFFERS as u16)
            .filter(|&n| cfg!(feature = "break-gem-restart-held") || !bit(&held, usize::from(n)));
        again(mem, &mut self.ring, &mut free)
    }

    /// The bytes of buffer `n`, which the caller holds.
    fn buffer(&self, n: u16) -> &'static mut [u8] {
        debug_assert!(usize::from(n) < BUFFERS);
        // SAFETY: `net` maps 512 buffers of BUFFER_LEN bytes (the object `net`), and the caller
        // holds buffer `n`: no other reference to it exists.
        unsafe {
            core::slice::from_raw_parts_mut(
                (self.net + usize::from(n) * BUFFER_LEN) as *mut u8,
                BUFFER_LEN,
            )
        }
    }

    /// The bytes of buffer `n` for the stack's copy of a frame (the loopback) - none: the stack
    /// reaches the buffers through `net_at`.
    fn rx_free(&mut self, mem: &mut impl Mem, n: u16) {
        if !self.ring.rx_give(mem, n) {
            // The ring holds as many slots as there are buffers of receiving.
            self.counts.doubles += 1;
        }
    }

    /// What the stack gave back: buffers of receiving (a buffer of sending that came through that
    /// ring goes to the pool) and buffers of sending it did not use.
    fn take_back(&mut self, mem: &mut impl Mem, lane: &Lane<'_>) {
        for _ in 0..SWITCH_BACK {
            let Some(word) = lane.rx_back.pop() else {
                break;
            };
            let n = word as u16;
            if usize::from(n) >= RX_BUFFERS {
                if usize::from(n) < BUFFERS {
                    self.book.release(n);
                }
            } else if cfg!(feature = "break-gem-no-held") || bit(&self.held, usize::from(n)) {
                set(&mut self.held, usize::from(n), false);
                self.rx_free(mem, n);
            } else {
                self.counts.doubles += 1;
            }
        }
        for _ in 0..SWITCH_BACK {
            let Some(word) = lane.tx_back.pop() else {
                break;
            };
            self.book.release(word as u16);
        }
    }

    /// One step over `lane`: what the stack gave goes to the rings, the completions of sending
    /// free their buffers, buffers are lent, and the frames of the wire go to the stack.
    pub fn step(&mut self, mem: &mut impl Mem, lane: &Lane<'_>) -> Out {
        let mut out = Out::default();
        self.take_back(mem, lane);
        for _ in 0..SWITCH_TX {
            let Some(word) = lane.tx_sub.pop() else {
                break;
            };
            let (n, len, _) = unpack_frame(word);
            let sendable = usize::from(n) >= RX_BUFFERS && usize::from(n) < BUFFERS;
            if sendable && self.ring.tx_push(mem, n, usize::from(len)) {
                self.counts.tx += 1;
                out.started = true;
            } else {
                if sendable {
                    self.book.release(n);
                }
                self.counts.tx_dropped += 1;
            }
        }
        for _ in 0..RECLAIM_STEP {
            let Some(done) = self.ring.tx_reap(mem) else {
                break;
            };
            self.counts.tx_done += 1;
            if !done.ok {
                self.counts.tx_failed += 1;
                out.failed = true;
            }
            self.book.release(done.n);
        }
        out.lent = self.lend(lane);
        let room = RX_AHEAD.saturating_sub(lane.rx_ready.len());
        let mut budget = SWITCH_RX.min(room);
        while budget > 0 {
            let Some(rx) = self.ring.rx_take(mem) else {
                break;
            };
            budget -= 1;
            let n = rx.n;
            let frame = &mut self.buffer(n)[HDR_LEN..];
            let whole = rx.ok && rx.len <= MAX_FRAME;
            let keep = whole
                && matches!(
                    frames::classify_frame(&frame[..rx.len], MAX_FRAME),
                    RxFrame::Frame(_)
                );
            if keep {
                self.buffer(n)[..HDR_LEN].fill(0);
                if lane.rx_ready.push(pack_frame(n, rx.len as u16, false)) {
                    set(&mut self.held, usize::from(n), true);
                    self.counts.rx += 1;
                    out.passed = true;
                    continue;
                }
            }
            self.counts.rx_dropped += 1;
            self.rx_free(mem, n);
        }
        out.more = RX_AHEAD > lane.rx_ready.len() && self.ring.rx_pending(mem)
            || !lane.tx_sub.is_empty()
            || !lane.rx_back.is_empty()
            || !lane.tx_back.is_empty();
        out
    }

    /// Lends buffers of sending to the stack while it holds fewer than `TX_SHARE`. True when the
    /// stack was out of them and has some now.
    fn lend(&mut self, lane: &Lane<'_>) -> bool {
        let mut lent = false;
        while lane.tx_supply.len() < TX_SHARE {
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
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::gemwatch::{Action, Fault, Recovery};
    use crate::spsc::Spsc;
    use core::sync::atomic::AtomicBool;
    use gem::regs::*;
    use gem::ring::{DESC_BYTES, Layout, RX_AT, TX_AT};
    use std::vec;
    use std::vec::Vec;

    /// Ring memory in host memory, no cache, and a controller that moves frames when asked.
    struct Dev {
        words: Vec<u32>,
        net: Vec<u8>,
        hw_rx: usize,
        hw_tx: usize,
        sent: Vec<Vec<u8>>,
        /// The next frame of sending fails with a late collision, and nothing is sent after it.
        fail: bool,
        halted: bool,
    }

    impl Mem for Dev {
        fn read(&mut self, at: usize) -> u32 {
            self.words[at / 4]
        }
        fn write(&mut self, at: usize, value: u32) {
            self.words[at / 4] = value;
        }
        fn wmb(&mut self) {}
        fn rmb(&mut self) {}
        fn clean(&mut self, _: u16, _: usize, _: usize) {}
        fn clean_invalidate(&mut self, _: u16, _: usize, _: usize) {}
    }

    const DMA_NET: u64 = 0x10_4000_0000;

    impl Dev {
        fn arrive(&mut self, frame: &[u8]) -> bool {
            let at = RX_AT + self.hw_rx * DESC_BYTES;
            let w0 = self.words[at / 4];
            if w0 & RXD_USED != 0 {
                return false;
            }
            let addr = u64::from(self.words[at / 4 + 2]) << 32 | u64::from(w0 & !3);
            let from = (addr - DMA_NET) as usize;
            self.net[from..from + frame.len()].copy_from_slice(frame);
            self.words[at / 4 + 1] = frame.len() as u32 | RXD_SOF | RXD_EOF;
            self.words[at / 4] = w0 | RXD_USED;
            self.hw_rx = (self.hw_rx + 1) % 256;
            true
        }

        fn send(&mut self) {
            while !self.halted {
                let at = TX_AT + self.hw_tx * DESC_BYTES;
                let status = self.words[at / 4 + 1];
                if status & TXD_USED != 0 {
                    return;
                }
                if core::mem::take(&mut self.fail) {
                    self.words[at / 4 + 1] = status | TXD_USED | TXD_LCOLL;
                    self.halted = true;
                    return;
                }
                let addr = u64::from(self.words[at / 4 + 2]) << 32 | u64::from(self.words[at / 4]);
                let from = (addr - DMA_NET) as usize;
                let len = (status & TXD_LEN_MASK) as usize;
                let frame = self.net[from..from + len].to_vec();
                self.sent.push(frame);
                self.words[at / 4 + 1] = status | TXD_USED;
                self.hw_tx = (self.hw_tx + 1) % 256;
            }
        }
    }

    struct Lanes {
        rx_ready: Spsc<256>,
        rx_back: Spsc<256>,
        tx_sub: Spsc<256>,
        tx_supply: Spsc<256>,
        tx_back: Spsc<256>,
        starved: AtomicBool,
    }

    impl Lanes {
        fn new() -> Lanes {
            Lanes {
                rx_ready: Spsc::new(),
                rx_back: Spsc::new(),
                tx_sub: Spsc::new(),
                tx_supply: Spsc::new(),
                tx_back: Spsc::new(),
                starved: AtomicBool::new(false),
            }
        }
        fn lane(&self) -> Lane<'_> {
            Lane {
                rx_ready: &self.rx_ready,
                rx_back: &self.rx_back,
                tx_sub: &self.tx_sub,
                tx_supply: &self.tx_supply,
                tx_back: &self.tx_back,
                starved: &self.starved,
            }
        }
    }

    fn setup() -> (Dev, GemWire) {
        let mut dev = Dev {
            words: vec![0; gem::ring::OBJECT_BYTES / 4],
            net: vec![0; 512 * BUFFER_LEN],
            hw_rx: 0,
            hw_tx: 0,
            sent: Vec::new(),
            fail: false,
            halted: false,
        };
        let mut ring = Rings::new(Layout {
            ring: 0x10_3fff_c000,
            net: DMA_NET,
        })
        .unwrap();
        ring.init(&mut dev);
        for n in 0..256 {
            assert!(ring.rx_give(&mut dev, n));
        }
        let wire = GemWire::new(ring, dev.net.as_ptr() as usize);
        (dev, wire)
    }

    fn ethernet(len: usize, seed: u8) -> Vec<u8> {
        let mut f: Vec<u8> = (0..len).map(|i| (i as u8) ^ seed).collect();
        f[..6].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
        f[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
        f[12..14].copy_from_slice(&[0x08, 0x00]);
        f[14] = 0x45;
        // Not 127.0.0.0/8.
        f[26..30].copy_from_slice(&[10, 77, 5, 1]);
        f[30..34].copy_from_slice(&[10, 77, 5, 2]);
        f
    }

    #[test]
    fn a_frame_of_the_wire_reaches_the_stack_with_a_zero_header_and_the_buffer_comes_back() {
        let (mut dev, mut wire) = setup();
        let lanes = Lanes::new();
        let f = ethernet(98, 1);
        assert!(dev.arrive(&f));
        // A second frame keeps a free slot in the ring, so that a double give would find room.
        assert!(dev.arrive(&ethernet(60, 2)));
        let out = wire.step(&mut dev, &lanes.lane());
        assert!(out.passed);
        let (n, len, _) = unpack_frame(lanes.rx_ready.pop().unwrap());
        assert_eq!(usize::from(len), f.len());
        let at = usize::from(n) * BUFFER_LEN;
        assert_eq!(&dev.net[at + HDR_LEN..at + HDR_LEN + f.len()], &f[..]);
        assert!(dev.net[at..at + HDR_LEN].iter().all(|&b| b == 0));
        // The stack gives the buffer back; the ring takes it again.
        assert!(lanes.rx_back.push(u32::from(n)));
        wire.step(&mut dev, &lanes.lane());
        assert_eq!(wire.counts().rx, 2);
        assert_eq!(wire.counts().doubles, 0);
        // Given back twice: the second is counted and not given to the ring again.
        assert!(lanes.rx_back.push(u32::from(n)));
        wire.step(&mut dev, &lanes.lane());
        assert_eq!(wire.counts().doubles, 1);
    }

    #[test]
    fn a_frame_of_the_stack_goes_on_the_ring_and_its_buffer_comes_back_to_the_pool() {
        let (mut dev, mut wire) = setup();
        let lanes = Lanes::new();
        // The first step lends the stack its buffers of sending.
        let out = wire.step(&mut dev, &lanes.lane());
        assert!(!out.started);
        assert_eq!(lanes.tx_supply.len(), TX_SHARE);
        let n = lanes.tx_supply.pop().unwrap() as u16;
        assert!(usize::from(n) >= 256);
        let f = ethernet(60, 7);
        let at = usize::from(n) * BUFFER_LEN + HDR_LEN;
        dev.net[at..at + 60].copy_from_slice(&f);
        assert!(lanes.tx_sub.push(pack_frame(n, 60, false)));
        let out = wire.step(&mut dev, &lanes.lane());
        assert!(out.started);
        dev.send();
        assert_eq!(dev.sent, [f]);
        wire.step(&mut dev, &lanes.lane());
        assert_eq!(wire.counts().tx, 1);
        // The buffer is in the pool again and lent anew.
        assert_eq!(lanes.tx_supply.len(), TX_SHARE);
    }

    #[test]
    fn frames_that_are_not_frames_are_dropped_and_their_buffers_return_to_the_controller() {
        let (mut dev, mut wire) = setup();
        let lanes = Lanes::new();
        let short = ethernet(60, 1)[..10].to_vec();
        let mut martian = ethernet(60, 2);
        martian[30..34].copy_from_slice(&[127, 0, 0, 1]);
        assert!(dev.arrive(&martian));
        assert!(dev.arrive(&short));
        assert!(dev.arrive(&ethernet(60, 3)));
        wire.step(&mut dev, &lanes.lane());
        assert_eq!(wire.counts().rx_dropped, 2);
        assert_eq!(wire.counts().rx, 1);
        assert_eq!(lanes.rx_ready.len(), 1);
    }

    #[test]
    fn the_ring_runs_around_under_traffic_both_ways() {
        let (mut dev, mut wire) = setup();
        let lanes = Lanes::new();
        let mut got = 0u32;
        let mut sent = 0u32;
        wire.step(&mut dev, &lanes.lane());
        for i in 0..2000u32 {
            let f = ethernet(60 + (i % 90) as usize, i as u8);
            assert!(dev.arrive(&f), "{i}");
            if let Some(n) = lanes.tx_supply.pop() {
                let at = n as usize * BUFFER_LEN + HDR_LEN;
                dev.net[at..at + 60].copy_from_slice(&ethernet(60, i as u8));
                assert!(lanes.tx_sub.push(pack_frame(n as u16, 60, false)));
            }
            wire.step(&mut dev, &lanes.lane());
            dev.send();
            while let Some(w) = lanes.rx_ready.pop() {
                let (n, len, _) = unpack_frame(w);
                let at = usize::from(n) * BUFFER_LEN + HDR_LEN;
                assert_eq!(dev.net[at..at + usize::from(len)], f[..]);
                got += 1;
                assert!(lanes.rx_back.push(u32::from(n)));
            }
            sent = dev.sent.len() as u32;
        }
        wire.step(&mut dev, &lanes.lane());
        got += lanes.rx_ready.len() as u32;
        assert_eq!(got, 2000);
        assert!(sent > 1900);
        assert_eq!(wire.counts().rx_dropped, 0);
        assert_eq!(wire.counts().doubles, 0);
        assert_eq!(wire.counts().tx_dropped, 0);
    }

    /// Lends the stack a buffer, fills it and hands a frame of 60 bytes to the wire.
    fn stack_sends(dev: &mut Dev, lanes: &Lanes, seed: u8) -> u16 {
        let n = lanes.tx_supply.pop().unwrap() as u16;
        let at = usize::from(n) * BUFFER_LEN + HDR_LEN;
        dev.net[at..at + 60].copy_from_slice(&ethernet(60, seed));
        assert!(lanes.tx_sub.push(pack_frame(n, 60, false)));
        n
    }

    #[test]
    fn a_failed_send_is_reported_and_a_restart_takes_every_buffer_back() {
        let (mut dev, mut wire) = setup();
        let lanes = Lanes::new();
        wire.step(&mut dev, &lanes.lane());
        // Three frames of the stack; the first fails and the others stay on the ring.
        dev.fail = true;
        for seed in 0..3 {
            stack_sends(&mut dev, &lanes, seed);
        }
        wire.step(&mut dev, &lanes.lane());
        dev.send();
        // Two frames of the wire: the stack holds them over the restart.
        assert!(dev.arrive(&ethernet(60, 4)));
        assert!(dev.arrive(&ethernet(60, 5)));
        let out = wire.step(&mut dev, &lanes.lane());
        assert!(out.failed);
        assert_eq!(wire.tx_pending(), 2);
        let held: Vec<u16> = core::iter::from_fn(|| lanes.rx_ready.pop())
            .map(|w| unpack_frame(w).0)
            .collect();
        let mut given = Vec::new();
        wire.restart::<Dev, ()>(&mut dev, |mem, ring, buffers| {
            ring.init(mem);
            for n in buffers {
                given.push(n);
                assert!(ring.rx_give(mem, n));
            }
            Ok(())
        })
        .unwrap();
        (dev.hw_rx, dev.hw_tx, dev.halted) = (0, 0, false);
        assert_eq!(given.len(), RX_BUFFERS - 2);
        assert!(held.iter().all(|n| !given.contains(n)));
        assert_eq!(wire.tx_pending(), 0);
        assert_eq!(wire.counts().tx_failed, 3);
        // The frames held come back and go to the ring; the pool is whole and traffic flows.
        for n in held {
            assert!(lanes.rx_back.push(u32::from(n)));
        }
        wire.step(&mut dev, &lanes.lane());
        assert_eq!(wire.counts().doubles, 0);
        assert_eq!(lanes.tx_supply.len(), TX_SHARE);
        let sent = dev.sent.len();
        for round in 0..600u32 {
            stack_sends(&mut dev, &lanes, round as u8);
            assert!(dev.arrive(&ethernet(60, round as u8)), "{round}");
            wire.step(&mut dev, &lanes.lane());
            dev.send();
            while let Some(w) = lanes.rx_ready.pop() {
                assert!(lanes.rx_back.push(u32::from(unpack_frame(w).0)));
            }
            wire.step(&mut dev, &lanes.lane());
        }
        assert_eq!(dev.sent.len(), sent + 600);
    }

    /// A half duplex line on which every third frame collides, for ten seconds in steps of a
    /// millisecond, with the rules of the switch thread for its faults.
    #[test]
    fn a_line_with_collisions_all_the_time_keeps_sending() {
        // Catches break-gem-send-ends and break-gem-send-unlimited.
        let (mut dev, mut wire) = setup();
        let lanes = Lanes::new();
        let mut recovery = Recovery::default();
        let (mut frames, mut restarts) = (0u32, 0u32);
        let mut sent_by_second = [0usize; 10];
        wire.step(&mut dev, &lanes.lane());
        for ms in 0..10_000u64 {
            let now = ms * 1_000_000;
            if !lanes.tx_supply.is_empty() {
                stack_sends(&mut dev, &lanes, ms as u8);
                frames += 1;
                dev.fail = frames.is_multiple_of(3);
            }
            let out = wire.step(&mut dev, &lanes.lane());
            let before = dev.sent.len();
            dev.send();
            sent_by_second[ms as usize / 1000] += dev.sent.len() - before;
            let failed = out.failed || wire.step(&mut dev, &lanes.lane()).failed;
            let action = failed.then(|| recovery.fault(Fault::Send, now));
            assert_ne!(action, Some(Action::End), "at {ms} ms");
            if action == Some(Action::Restart) || recovery.due(now).is_some() {
                wire.restart::<Dev, ()>(&mut dev, |mem, ring, buffers| {
                    ring.init(mem);
                    for n in buffers {
                        assert!(ring.rx_give(mem, n));
                    }
                    Ok(())
                })
                .unwrap();
                (dev.hw_rx, dev.hw_tx, dev.halted) = (0, 0, false);
                restarts += 1;
            }
        }
        // Eight at once, then at most one in 100 ms.
        assert!(restarts <= 8 + 101, "{restarts}");
        assert!(sent_by_second.iter().all(|&n| n >= 5), "{sent_by_second:?}");
        // No buffer of sending is lost: a last restart takes back what is on the ring.
        assert_eq!(wire.counts().doubles, 0);
        wire.restart::<Dev, ()>(&mut dev, |mem, ring, _| {
            ring.init(mem);
            Ok(())
        })
        .unwrap();
        wire.step(&mut dev, &lanes.lane());
        assert_eq!(lanes.tx_supply.len(), TX_SHARE);
    }
}
