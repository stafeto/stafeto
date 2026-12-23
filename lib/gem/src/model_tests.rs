// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The rings, the cache maintenance and the bring-up against a model of the controller.
//!
//! The model has what the breaks must show: a memory with a data cache over it (write-allocate,
//! lines of 64 bytes, a program's dirty line goes back to memory when it is evicted, a line can be
//! loaded at any time), a controller that is not coherent with the cache, and descriptors in
//! uncached memory whose stores reach the controller in any order within one barrier epoch: when
//! the model lets the controller run between two stores, it sees the last store of the epoch and
//! none of the earlier ones.

extern crate std;

use crate::inbound::{self, Bridge, Inbound, Window};
use crate::phy::{self, Duplex};
use crate::regs::*;
use crate::ring::*;
use crate::up::{self, Setup, Speed};
use crate::{Bus, MODULE_ID, NETCTL_MDEN, NETSR_PHY_IDLE, PHYMNTNC, PHYMNTNC_REG_SHIFT};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::vec;
use std::vec::Vec;

const LINE: usize = 64;
const DMA_NET: u64 = 0x10_0000_0000 + 0x4000_0000;
const DMA_RING: u64 = 0x10_0000_0000 + 0x3fff_c000;
const RX_BUFFERS: u16 = 256;

fn layout() -> Layout {
    Layout {
        ring: DMA_RING,
        net: DMA_NET,
    }
}

/// What happened, in order, for the tests of the order of the bring-up.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Ev {
    Desc(usize, u32),
    Reg(usize, u32),
    Open,
    Close,
}

type Log = Rc<RefCell<Vec<Ev>>>;

struct Model {
    // The rings: what the controller sees, and the stores of the program not yet ordered.
    ring: Vec<u32>,
    pending: Vec<(usize, u32)>,
    // The buffers: memory, and the cache over it (line address to bytes and dirty flag).
    mem: Vec<u8>,
    cache: BTreeMap<usize, ([u8; LINE], bool)>,
    // The controller.
    /// The status bits the next frame of sending fails with, after which the transmitter stops
    /// until it is disabled.
    fail_tx: Option<u32>,
    halted: bool,
    hw_tx: usize,
    hw_rx: usize,
    on: bool,
    started: bool,
    sent: Vec<Vec<u8>>,
    dropped: u32,
    /// The controller looks at the rings after every store of the program.
    eager: bool,
    log: Log,
    // The registers of the controller.
    regs: BTreeMap<usize, u32>,
}

impl Model {
    fn new() -> Model {
        let mut regs = BTreeMap::new();
        regs.insert(MODULE_ID, 0x0007_0109);
        regs.insert(CFG6, CFG6_DMA64 | 0x0f);
        regs.insert(CFG8, 0x0202_0000);
        regs.insert(NETCFG, 2 << 21 | 5 << 18 | 2);
        regs.insert(DMACR, 0x0000_0004);
        regs.insert(NETCTL, NETCTL_MDEN);
        Model {
            ring: vec![0; OBJECT_BYTES / 4],
            pending: Vec::new(),
            mem: vec![0; 512 * BUFFER_LEN],
            cache: BTreeMap::new(),
            hw_tx: 0,
            hw_rx: 0,
            on: false,
            started: false,
            sent: Vec::new(),
            dropped: 0,
            fail_tx: None,
            halted: false,
            eager: false,
            log: Rc::default(),
            regs,
        }
    }

    fn buffer_at(&self, dma: u64) -> usize {
        (dma - DMA_NET) as usize
    }

    // ---- the program's view of the buffers, through the cache ----

    fn fill(&mut self, line: usize) {
        if !self.cache.contains_key(&line) {
            let mut bytes = [0; LINE];
            bytes.copy_from_slice(&self.mem[line..line + LINE]);
            self.cache.insert(line, (bytes, false));
        }
    }

    fn cpu_write(&mut self, n: u16, off: usize, data: &[u8]) {
        let base = n as usize * BUFFER_LEN + off;
        for (i, &b) in data.iter().enumerate() {
            let a = base + i;
            let line = a / LINE * LINE;
            self.fill(line);
            let entry = self.cache.get_mut(&line).unwrap();
            entry.0[a - line] = b;
            entry.1 = true;
        }
    }

    fn cpu_read(&mut self, n: u16, off: usize, len: usize) -> Vec<u8> {
        let base = n as usize * BUFFER_LEN + off;
        (0..len)
            .map(|i| {
                let a = base + i;
                let line = a / LINE * LINE;
                self.fill(line);
                self.cache[&line].0[a - line]
            })
            .collect()
    }

    /// The CPU loads the lines of buffer `n` ahead of use.
    fn speculate(&mut self, n: u16) {
        let base = n as usize * BUFFER_LEN;
        for line in (base..base + BUFFER_LEN).step_by(LINE) {
            self.fill(line);
        }
    }

    /// The cache writes back the dirty lines of buffer `n` and keeps them.
    fn evict(&mut self, n: u16) {
        let base = n as usize * BUFFER_LEN;
        for line in (base..base + BUFFER_LEN).step_by(LINE) {
            if let Some((bytes, dirty)) = self.cache.get_mut(&line)
                && *dirty
            {
                self.mem[line..line + LINE].copy_from_slice(bytes);
                *dirty = false;
            }
            self.cache.remove(&line);
        }
    }

    fn lines(n: u16, from: usize, len: usize) -> impl Iterator<Item = usize> {
        let base = n as usize * BUFFER_LEN + from;
        (base / LINE * LINE..base + len).step_by(LINE)
    }

    // ---- the controller ----

    fn dev_read(&self, at: usize) -> u32 {
        match self.pending.last() {
            Some(&(a, v)) if a == at => v,
            _ => self.ring[at / 4],
        }
    }

    fn dev_write(&mut self, at: usize, v: u32) {
        // The controller's store comes after the program's in this word.
        self.pending.retain(|(a, _)| *a != at);
        self.ring[at / 4] = v;
    }

    /// The controller sends what is on the ring.
    fn dev_tx(&mut self) {
        if !self.on || !self.started || self.halted {
            return;
        }
        loop {
            let at = TX_AT + self.hw_tx * DESC_BYTES;
            let status = self.dev_read(at + 4);
            if status & TXD_USED != 0 {
                break;
            }
            if let Some(bits) = self.fail_tx.take() {
                self.dev_write(at + 4, status | TXD_USED | bits);
                self.halted = true;
                self.started = false;
                return;
            }
            let addr = u64::from(self.dev_read(at + 8)) << 32 | u64::from(self.dev_read(at));
            let len = (status & TXD_LEN_MASK) as usize;
            let from = self.buffer_at(addr);
            let frame = self.mem[from..from + len].to_vec();
            self.sent.push(frame);
            self.dev_write(at + 4, status | TXD_USED);
            self.hw_tx = (self.hw_tx + 1) % SLOTS;
            if status & TXD_WRAP != 0 {
                assert_eq!(self.hw_tx, 0);
            }
        }
    }

    /// A frame arrives. The controller writes it to the buffer at the head of the ring, or drops
    /// it when the program owns that descriptor.
    fn dev_rx(&mut self, frame: &[u8]) -> bool {
        if !self.on {
            return false;
        }
        let at = RX_AT + self.hw_rx * DESC_BYTES;
        let w0 = self.dev_read(at);
        if w0 & RXD_USED != 0 {
            self.dropped += 1;
            return false;
        }
        let addr = u64::from(self.dev_read(at + 8)) << 32 | u64::from(w0 & !(RXD_USED | RXD_WRAP));
        let from = self.buffer_at(addr);
        self.mem[from..from + frame.len()].copy_from_slice(frame);
        self.dev_write(at + 4, frame.len() as u32 | RXD_SOF | RXD_EOF);
        self.dev_write(at, w0 | RXD_USED);
        if w0 & RXD_WRAP != 0 {
            self.hw_rx = 0;
        } else {
            self.hw_rx += 1;
        }
        true
    }

    fn step(&mut self) {
        if self.eager {
            self.dev_tx();
        }
    }
}

impl Mem for Model {
    fn read(&mut self, at: usize) -> u32 {
        match self.pending.iter().rev().find(|(a, _)| *a == at) {
            Some(&(_, v)) => v,
            None => self.ring[at / 4],
        }
    }

    fn write(&mut self, at: usize, value: u32) {
        self.log.borrow_mut().push(Ev::Desc(at, value));
        self.pending.push((at, value));
        self.step();
    }

    fn wmb(&mut self) {
        for (a, v) in std::mem::take(&mut self.pending) {
            self.ring[a / 4] = v;
        }
        self.step();
    }

    fn rmb(&mut self) {}

    fn clean(&mut self, n: u16, from: usize, len: usize) {
        for line in Model::lines(n, from, len) {
            if let Some((bytes, dirty)) = self.cache.get_mut(&line)
                && *dirty
            {
                self.mem[line..line + LINE].copy_from_slice(bytes);
                *dirty = false;
            }
        }
    }

    fn clean_invalidate(&mut self, n: u16, from: usize, len: usize) {
        self.clean(n, from, len);
        for line in Model::lines(n, from, len) {
            self.cache.remove(&line);
        }
    }
}

impl Bus for Model {
    fn read(&self, offset: usize) -> u32 {
        self.regs.get(&offset).copied().unwrap_or(0)
    }

    fn write(&mut self, offset: usize, value: u32) {
        self.log.borrow_mut().push(Ev::Reg(offset, value));
        if offset == NETCTL {
            self.on = value & (NETCTL_RXEN | NETCTL_TXEN) != 0;
            if value & NETCTL_TXEN == 0 {
                self.started = false;
                self.halted = false;
            }
            if value & NETCTL_STARTTX != 0 {
                self.started = true;
                self.step();
            }
            self.regs.insert(offset, value & !NETCTL_STARTTX);
            return;
        }
        // A write of a queue's base sets the controller's pointer there.
        if offset == TXQBASE {
            self.hw_tx = 0;
        }
        if offset == RXQBASE {
            self.hw_rx = 0;
        }
        self.regs.insert(offset, value);
    }

    fn pause_us(&self, _: u32) {}
}

struct FakeBridge {
    regs: BTreeMap<usize, u32>,
}

impl Bridge for FakeBridge {
    fn read(&self, offset: usize) -> u32 {
        self.regs.get(&offset).copied().unwrap_or(0)
    }
    fn write(&mut self, offset: usize, value: u32) {
        self.regs.insert(offset, value);
    }
}

/// The window whose opening and closing the order tests log.
struct LoggedWindow {
    log: Log,
}

impl Inbound for LoggedWindow {
    fn open(&mut self) {
        self.log.borrow_mut().push(Ev::Open);
    }
    fn close(&mut self) {
        self.log.borrow_mut().push(Ev::Close);
    }
}

fn rings() -> Rings {
    Rings::new(layout()).unwrap()
}

/// A model with the rings written and every receive slot given, the controller on.
fn running(eager: bool) -> (Model, Rings) {
    let mut m = Model::new();
    let mut r = rings();
    r.init(&mut m);
    for n in 0..RX_BUFFERS {
        assert!(r.rx_give(&mut m, n));
    }
    assert!(r.complete().is_some());
    m.on = true;
    m.started = true;
    m.eager = eager;
    (m, r)
}

fn frame(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(7) ^ seed).collect()
}

// ---- descriptors, wrap, ownership ----

#[test]
fn the_rings_start_owned_by_the_program_and_wrap_at_the_last_descriptor() {
    let mut m = Model::new();
    let mut r = rings();
    r.init(&mut m);
    m.wmb();
    for i in 0..SLOTS {
        let wrap = i == SLOTS - 1;
        assert_eq!(
            m.ring[(TX_AT + i * 16 + 4) / 4],
            TXD_USED | if wrap { TXD_WRAP } else { 0 }
        );
        assert_eq!(
            m.ring[(RX_AT + i * 16) / 4],
            RXD_USED | if wrap { RXD_WRAP } else { 0 }
        );
    }
    // The dummies the controller reads for the queues it has beyond the first.
    assert_eq!(m.ring[(TX_DUMMY_AT + 4) / 4], TXD_USED | TXD_WRAP);
    assert_eq!(m.ring[RX_DUMMY_AT / 4], RXD_USED | RXD_WRAP);
    assert!(r.complete().is_none(), "no receive slot is given yet");
}

#[test]
fn a_given_receive_slot_has_the_address_split_and_no_ownership_bit() {
    let (mut m, _) = running(false);
    let at = RX_AT + 5 * 16;
    let addr = layout().frame(5);
    assert_eq!(m.ring[at / 4] & RXD_USED, 0);
    assert_eq!(m.ring[at / 4] & !3, addr as u32);
    assert_eq!(m.ring[(at + 8) / 4], (addr >> 32) as u32);
    assert_eq!(m.ring[(at + 4) / 4], 0);
    assert_eq!(m.ring[(RX_AT + 255 * 16) / 4] & RXD_WRAP, RXD_WRAP);
    assert_eq!(m.ring[(RX_AT + 254 * 16) / 4] & RXD_WRAP, 0);
    // The frame lies HDR_LEN bytes into the buffer and the address is a multiple of 4.
    assert_eq!(addr % 4, 0);
    assert_eq!(addr, DMA_NET + 5 * 2048 + 12);
    let _ = &mut m;
}

#[test]
fn a_frame_of_sending_has_the_last_flag_the_length_and_wrap_at_the_end() {
    let (mut m, mut r) = running(false);
    m.cpu_write(256, HDR_LEN, &frame(64, 1));
    assert!(r.tx_push(&mut m, 256, 64));
    let at = TX_AT;
    assert_eq!(m.ring[(at + 4) / 4], 64 | TXD_LAST);
    assert_eq!(m.ring[at / 4] as u64, layout().frame(256) & 0xffff_ffff);
    assert_eq!(m.ring[(at + 8) / 4], (layout().frame(256) >> 32) as u32);
    for i in 1..SLOTS {
        m.cpu_write(257, HDR_LEN, &frame(60, 2));
        assert!(r.tx_push(&mut m, 257, 60), "{i}");
    }
    assert_eq!(
        m.ring[(TX_AT + 255 * 16 + 4) / 4],
        60 | TXD_LAST | TXD_WRAP,
        "the last descriptor ends the ring"
    );
    assert_eq!(r.tx_free(), 0);
    assert!(!r.tx_push(&mut m, 257, 60), "a full ring takes no frame");
}

#[test]
fn a_length_that_is_no_frame_is_refused() {
    let (mut m, mut r) = running(false);
    assert!(!r.tx_push(&mut m, 256, 0));
    assert!(!r.tx_push(&mut m, 256, 1515));
    assert!(r.tx_push(&mut m, 256, 1514));
}

#[test]
fn sending_runs_around_the_ring_in_order_and_the_slots_come_back() {
    let (mut m, mut r) = running(true);
    let mut next = 0u32;
    let mut reaped = 0u32;
    for round in 0..7 {
        let mut batch = 0;
        while r.tx_free() > 0 && batch < 100 {
            let n = 256 + (next % 256) as u16;
            let f = frame(60 + (next % 40) as usize, next as u8);
            m.cpu_write(n, HDR_LEN, &f);
            assert!(r.tx_push(&mut m, n, f.len()), "round {round}");
            next += 1;
            batch += 1;
        }
        while let Some(done) = r.tx_reap(&mut m) {
            assert!(done.ok);
            assert_eq!(done.n, 256 + (reaped % 256) as u16);
            reaped += 1;
        }
    }
    assert_eq!(reaped, next);
    assert_eq!(m.sent.len() as u32, next);
    for (i, got) in m.sent.iter().enumerate() {
        assert_eq!(*got, frame(60 + (i % 40), i as u8), "frame {i}");
    }
}

#[test]
fn receiving_runs_around_the_ring_and_a_full_ring_drops() {
    let (mut m, mut r) = running(false);
    let mut seen = 0usize;
    let mut want = Vec::new();
    for i in 0..700u32 {
        let f = frame(64 + (i % 200) as usize, i as u8);
        if m.dev_rx(&f) {
            want.push(f);
        }
        // The program drains every third frame and gives the buffer back at once.
        if i % 3 == 0 {
            while let Some(rx) = r.rx_take(&mut m) {
                assert!(rx.ok);
                let got = m.cpu_read(rx.n, HDR_LEN, rx.len);
                assert_eq!(got, want[seen], "frame {seen}");
                seen += 1;
                assert!(r.rx_give(&mut m, rx.n));
            }
        }
    }
    assert_eq!(m.dropped, 0);
    // A ring nobody drains fills up: the 256 buffers are used and the next frame is dropped.
    let (mut m, mut r) = running(false);
    for i in 0..SLOTS {
        assert!(m.dev_rx(&frame(70, i as u8)), "{i}");
    }
    assert!(!m.dev_rx(&frame(70, 0)));
    assert_eq!(m.dropped, 1);
    assert_eq!(r.rx_free(), 0, "every slot is out until a frame is taken");
    assert!(r.rx_take(&mut m).is_some());
    assert_eq!(r.rx_free(), 1);
}

#[test]
fn a_frame_without_its_last_flag_is_not_ok() {
    let (mut m, mut r) = running(false);
    let at = RX_AT;
    m.ring[(at + 4) / 4] = 100 | RXD_SOF;
    m.ring[at / 4] |= RXD_USED;
    let rx = r.rx_take(&mut m).unwrap();
    assert!(!rx.ok);
    assert_eq!(rx.len, 100);
    // A bad checksum is not ok either.
    m.ring[(RX_AT + 16 + 4) / 4] = 100 | RXD_SOF | RXD_EOF | RXD_BADFCS;
    m.ring[(RX_AT + 16) / 4] |= RXD_USED;
    assert!(!r.rx_take(&mut m).unwrap().ok);
}

#[test]
fn the_three_frame_lengths_go_both_ways() {
    for len in [64usize, 65, 1514] {
        let (mut m, mut r) = running(true);
        let f = frame(len, len as u8);
        m.cpu_write(300, HDR_LEN, &f);
        assert!(r.tx_push(&mut m, 300, len));
        assert_eq!(m.sent, std::slice::from_ref(&f), "sent {len}");
        assert_eq!(r.tx_reap(&mut m).map(|t| (t.n, t.ok)), Some((300, true)));
        assert!(m.dev_rx(&f));
        let rx = r.rx_take(&mut m).unwrap();
        assert!(rx.ok && rx.len == len);
        assert_eq!(m.cpu_read(rx.n, HDR_LEN, len), f, "received {len}");
    }
}

// ---- cache maintenance ----

/// A buffer the program wrote (the header, zeroed) is given to the controller; a line is loaded
/// by the CPU while the controller owns the buffer; the cache writes back what it still holds;
/// the frame arrives; the program reads it.
fn receive_over_a_dirty_buffer(speculate_after_give: bool) -> (Vec<u8>, Vec<u8>) {
    let (mut m, mut r) = running(false);
    // Buffer 0 was given by `running`. Take a round: a frame, take, the program zeroes the
    // header (as the service does) and gives the buffer back.
    let first = frame(100, 9);
    assert!(m.dev_rx(&first));
    let rx = r.rx_take(&mut m).unwrap();
    assert_eq!(rx.n, 0);
    m.cpu_write(rx.n, 0, &[0; HDR_LEN]);
    m.cpu_write(rx.n, HDR_LEN + 40, &[0xee; 8]);
    assert!(r.rx_give(&mut m, rx.n));
    if speculate_after_give {
        m.speculate(rx.n);
    }
    // The slots between are taken by frames the program leaves; the controller reaches slot 0
    // again after 256 frames.
    for i in 1..256 {
        assert!(m.dev_rx(&frame(64, i as u8)), "{i}");
    }
    for _ in 1..256 {
        let t = r.rx_take(&mut m).unwrap();
        assert!(r.rx_give(&mut m, t.n));
    }
    let want = frame(150, 77);
    assert!(m.dev_rx(&want));
    m.evict(0);
    let rx = r.rx_take(&mut m).unwrap();
    assert_eq!(rx.n, 0);
    (m.cpu_read(rx.n, HDR_LEN, rx.len), want)
}

#[test]
fn a_received_frame_reads_back_as_the_controller_wrote_it() {
    let (got, want) = receive_over_a_dirty_buffer(true);
    assert_eq!(got, want);
}

#[test]
fn the_cache_of_a_buffer_the_controller_owns_does_not_come_back_over_its_frame() {
    // The program's dirty lines are written back and dropped before the controller gets the
    // buffer: a later write-back of the cache cannot land over the frame. Catches
    // break-no-invalidate-before.
    let (got, want) = receive_over_a_dirty_buffer(false);
    assert_eq!(got, want);
}

#[test]
fn lines_loaded_while_the_controller_owns_a_buffer_are_dropped_before_the_program_reads() {
    // A line the CPU loaded while the buffer was the controller's holds the old bytes: dropped
    // after the frame arrived. Catches break-no-invalidate-after.
    let (mut m, mut r) = running(false);
    let f = frame(200, 3);
    m.speculate(0);
    assert!(m.dev_rx(&f));
    let rx = r.rx_take(&mut m).unwrap();
    assert_eq!(m.cpu_read(rx.n, HDR_LEN, rx.len), f);
}

#[test]
fn a_frame_of_sending_reaches_memory_before_the_controller_may_read_it() {
    // The frame is in the cache only (dirty); the controller reads memory. The controller looks
    // after every store, so it reads the frame as soon as the descriptor is handed over. Catches
    // break-no-clean.
    let (mut m, mut r) = running(true);
    let f = frame(300, 5);
    m.cpu_write(256, HDR_LEN, &f);
    assert!(r.tx_push(&mut m, 256, f.len()));
    assert_eq!(m.sent, [f]);
}

#[test]
fn the_descriptor_is_handed_over_after_its_other_words_are_visible() {
    // The controller looks after every store and sees the last store of an epoch alone: with the
    // barrier missing between the address words and the status, the status reaches it first and
    // it reads an address that is not written yet. Catches break-no-barrier.
    let (mut m, mut r) = running(true);
    let f = frame(100, 8);
    m.cpu_write(260, HDR_LEN, &f);
    assert!(r.tx_push(&mut m, 260, 100));
    assert_eq!(m.sent, [f]);
    // The same for a receive slot: the controller must not see the low word, which hands the
    // slot over, before the high word and the status.
    let mut m = Model::new();
    let mut r = rings();
    r.init(&mut m);
    m.on = true;
    for n in 0..RX_BUFFERS {
        r.rx_give(&mut m, n);
        // After each give, the controller sees the committed state: every given slot is whole.
        let at = RX_AT + usize::from(n) * 16;
        let w0 = m.ring[at / 4];
        if w0 & RXD_USED == 0 {
            assert_eq!(
                u64::from(m.ring[(at + 8) / 4]) << 32 | u64::from(w0 & !3),
                layout().frame(n)
            );
            assert_eq!(m.ring[(at + 4) / 4], 0);
        }
    }
}

// ---- the order of the bring-up ----

/// The model as two handles, a bus and a memory, over one controller.
#[derive(Clone)]
struct Shared(Rc<RefCell<Model>>);

impl Bus for Shared {
    fn read(&self, offset: usize) -> u32 {
        Bus::read(&*self.0.borrow(), offset)
    }
    fn write(&mut self, offset: usize, value: u32) {
        Bus::write(&mut *self.0.borrow_mut(), offset, value);
    }
    fn pause_us(&self, _: u32) {}
}

impl Mem for Shared {
    fn read(&mut self, at: usize) -> u32 {
        Mem::read(&mut *self.0.borrow_mut(), at)
    }
    fn write(&mut self, at: usize, value: u32) {
        Mem::write(&mut *self.0.borrow_mut(), at, value);
    }
    fn wmb(&mut self) {
        self.0.borrow_mut().wmb();
    }
    fn rmb(&mut self) {}
    fn clean(&mut self, n: u16, from: usize, len: usize) {
        self.0.borrow_mut().clean(n, from, len);
    }
    fn clean_invalidate(&mut self, n: u16, from: usize, len: usize) {
        self.0.borrow_mut().clean_invalidate(n, from, len);
    }
}

fn setup() -> Setup {
    Setup {
        mac: [0x02, 1, 2, 3, 4, 5],
        speed: Speed {
            mbit: 1000,
            duplex: Duplex::Full,
        },
    }
}

/// Runs the bring-up over a model; returns the model and the log of what the controller's
/// registers, the rings and the window saw, in order.
fn bring_up_logged() -> (Rc<RefCell<Model>>, Rings, Vec<Ev>) {
    let model = Rc::new(RefCell::new(Model::new()));
    let log = model.borrow().log.clone();
    let mut bus = Shared(model.clone());
    let mut mem = Shared(model.clone());
    let mut window = LoggedWindow { log: log.clone() };
    let mut r = rings();
    up::bring_up(
        &mut bus,
        &mut mem,
        &mut window,
        &mut r,
        &setup(),
        0..RX_BUFFERS,
    )
    .unwrap();
    let events = log.borrow().clone();
    (model, r, events)
}

fn position(events: &[Ev], wanted: impl Fn(&Ev) -> bool) -> Option<usize> {
    events.iter().position(wanted)
}

fn rposition(events: &[Ev], wanted: impl Fn(&Ev) -> bool) -> Option<usize> {
    events.iter().rposition(wanted)
}

fn enables(e: &Ev) -> bool {
    matches!(e, Ev::Reg(NETCTL, v) if v & (NETCTL_RXEN | NETCTL_TXEN) != 0)
}

#[test]
fn receiving_and_sending_are_enabled_after_the_rings_are_complete() {
    // Catches break-early-enable.
    let (_, r, events) = bring_up_logged();
    assert!(r.complete().is_some());
    let enable = position(&events, enables).expect("enabled");
    let last_desc = rposition(&events, |e| matches!(e, Ev::Desc(..))).expect("rings written");
    let base = rposition(
        &events,
        |e| matches!(e, Ev::Reg(RXQBASE | TXQBASE, v) if *v != 0),
    )
    .expect("the controller was pointed at the rings");
    assert!(
        last_desc < enable,
        "every descriptor is written before the enable"
    );
    assert!(
        base < enable,
        "the rings are known to the controller before the enable"
    );
    // And once only, by the single write that sets both.
    assert_eq!(events.iter().filter(|e| enables(e)).count(), 1);
}

#[test]
fn the_inbound_window_opens_after_the_rings_and_before_the_enable() {
    // Catches break-window-early: the window is open from the point where the rings are written
    // and the controller is pointed at them, and that point is the latest the enable allows.
    let (_, _, events) = bring_up_logged();
    let open = position(&events, |e| *e == Ev::Open).expect("opened");
    let last_desc = rposition(&events, |e| matches!(e, Ev::Desc(..))).unwrap();
    let base = rposition(
        &events,
        |e| matches!(e, Ev::Reg(RXQBASE | TXQBASE, v) if *v != 0),
    )
    .unwrap();
    let last_config = rposition(&events, |e| {
        matches!(e, Ev::Reg(NETCFG | DMACR | LADDRL0, _))
    })
    .unwrap();
    let enable = position(&events, enables).unwrap();
    assert!(last_desc < open && base < open && last_config < open);
    assert!(open < enable);
    assert_eq!(events.iter().filter(|e| **e == Ev::Open).count(), 1);
}

#[test]
fn the_controller_is_pointed_at_rings_in_the_window_and_the_other_queues_are_parked() {
    let (m, _, _) = bring_up_logged();
    let m = m.borrow();
    let tx = layout().ring + TX_AT as u64;
    let rx = layout().ring + RX_AT as u64;
    assert_eq!(m.regs[&TXQBASE], tx as u32);
    assert_eq!(m.regs[&TXQBASEHI], (tx >> 32) as u32);
    assert_eq!(m.regs[&RXQBASE], rx as u32);
    assert_eq!(m.regs[&RXQBASEHI], (rx >> 32) as u32);
    // CFG6 of the model names queues 1 to 3: each is disabled over a dummy descriptor.
    for i in 1..4 {
        assert_eq!(
            m.regs[&(TXQ1BASE + (i - 1) * 4)],
            (layout().ring as u32 + TX_DUMMY_AT as u32) | QBASE_DISABLE
        );
        assert_eq!(
            m.regs[&(RXQ1BASE + (i - 1) * 4)],
            (layout().ring as u32 + RX_DUMMY_AT as u32) | QBASE_DISABLE
        );
    }
    assert!(!m.regs.contains_key(&(TXQ1BASE + 3 * 4)));
}

#[test]
fn no_checksum_offload_either_way_and_the_speed_and_duplex_are_set() {
    let (m, _, _) = bring_up_logged();
    let m = m.borrow();
    let cfg = m.regs[&NETCFG];
    assert_eq!(cfg & NETCFG_RXCSUMEN, 0);
    assert_eq!(m.regs[&DMACR] & DMACR_TXCSUMEN, 0);
    assert_eq!(
        cfg & (NETCFG_100 | NETCFG_1000 | NETCFG_FDEN),
        NETCFG_100 | NETCFG_1000 | NETCFG_FDEN
    );
    assert_eq!(cfg & NETCFG_FCSREM, NETCFG_FCSREM);
    assert_eq!(
        cfg & (NETCFG_COPYALL | NETCFG_MCASTHASHEN | NETCFG_BCASTDI),
        0
    );
    // The bus width bits and the management divider were kept.
    assert_eq!(cfg >> 21 & 3, 2);
    assert_eq!(cfg >> 18 & 7, 5);
    let dma = m.regs[&DMACR];
    assert_eq!(dma & DMACR_DMA64, DMACR_DMA64);
    assert_eq!(dma >> DMACR_RXBUF_SHIFT & 0xff, RX_UNITS);
    assert_eq!(m.regs[&LADDRL0], 0x0302_0102);
    assert_eq!(m.regs[&LADDRH0], 0x0504);
}

#[test]
fn slower_links_set_their_own_bits() {
    for (mbit, duplex, want) in [
        (100, Duplex::Full, NETCFG_100 | NETCFG_FDEN),
        (100, Duplex::Half, NETCFG_100),
        (10, Duplex::Full, NETCFG_FDEN),
    ] {
        let mut m = Model::new();
        up::configure(
            &mut m,
            &Setup {
                mac: [0; 6],
                speed: Speed { mbit, duplex },
            },
        );
        let cfg = m.regs[&NETCFG];
        assert_eq!(
            cfg & (NETCFG_100 | NETCFG_1000 | NETCFG_FDEN),
            want,
            "{mbit} {duplex:?}"
        );
    }
}

#[test]
fn a_controller_that_is_not_a_gem_with_64_bit_descriptors_is_refused() {
    let mut m = Model::new();
    m.regs.insert(MODULE_ID, 0x0002_0118);
    assert_eq!(up::caps(&m).unwrap_err(), up::Error::NotAGem(0x0002_0118));
    let mut m = Model::new();
    m.regs.insert(CFG6, 0x0f);
    assert_eq!(up::caps(&m).unwrap_err(), up::Error::No64Bit);
}

#[test]
fn rings_that_cross_a_4_gib_boundary_are_refused() {
    let bad = Layout {
        ring: 0x10_ffff_f000,
        net: DMA_NET,
    };
    assert_eq!(Rings::new(bad).err(), Some(Error::RingsCross4G));
}

#[test]
fn stopping_clears_both_enables_and_closes_the_window() {
    let model = Rc::new(RefCell::new(Model::new()));
    let log = model.borrow().log.clone();
    let mut bus = Shared(model.clone());
    let mut mem = Shared(model.clone());
    let mut window = LoggedWindow { log: log.clone() };
    let mut r = rings();
    let mut up = up::bring_up(
        &mut bus,
        &mut mem,
        &mut window,
        &mut r,
        &setup(),
        0..RX_BUFFERS,
    )
    .unwrap();
    up.start_tx(&mut bus);
    assert!(up.stop(&mut bus, &mut window));
    let netctl = Bus::read(&bus, NETCTL);
    assert_eq!(netctl & (NETCTL_RXEN | NETCTL_TXEN), 0);
    assert_eq!(
        netctl & NETCTL_MDEN,
        NETCTL_MDEN,
        "the management port stays on"
    );
    assert_eq!(log.borrow().last(), Some(&Ev::Close));
}

#[test]
fn the_statistics_are_read_with_their_names() {
    let mut m = Model::new();
    m.regs.insert(TXCNT, 1000);
    m.regs.insert(RXCNT, 1000);
    m.regs.insert(RXFCSCNT, 3);
    let s = up::stats(&mut m);
    assert_eq!((s.tx_frames, s.rx_frames), (1000, 1000));
    assert_eq!(
        s.errors[up::ERROR_NAMES.iter().position(|n| *n == "rx-fcs").unwrap()],
        3
    );
    assert_eq!(s.error_total(), 3);
}

// ---- the window of the bridge ----

#[test]
fn the_window_maps_64_gib_of_memory_at_the_pci_address_of_the_dma_offset() {
    let mut bridge = FakeBridge {
        regs: BTreeMap::new(),
    };
    // What the firmware left in the first window: closed, enable bit up.
    bridge.regs.insert(inbound::BAR_LO, 0);
    bridge.regs.insert(inbound::REMAP_LO, 1);
    let mut w = Window::new(bridge);
    w.open();
    assert!(w.is_open());
    let b = w.bridge();
    assert_eq!(
        b.regs[&inbound::BAR_LO],
        21,
        "2^36 bytes: the field is 36 - 15"
    );
    assert_eq!(
        b.regs[&inbound::BAR_HI],
        0x10,
        "the PCI address 0x10_0000_0000"
    );
    assert_eq!(b.regs[&inbound::REMAP_LO], 1, "physical address 0, enabled");
    assert_eq!(b.regs[&inbound::REMAP_HI], 0);
    w.close();
    let b = w.bridge();
    assert_eq!(b.regs[&inbound::BAR_LO], 0);
    assert_eq!(b.regs[&inbound::REMAP_LO], 0);
    assert!(!w.is_open());
}

#[test]
fn closing_never_puts_an_open_window_of_an_earlier_instance_back() {
    let mut bridge = FakeBridge {
        regs: BTreeMap::new(),
    };
    // A driver died with its window open; the next one opens and closes.
    bridge.regs.insert(inbound::BAR_LO, inbound::SIZE_FIELD);
    bridge.regs.insert(inbound::BAR_HI, 0x10);
    bridge.regs.insert(inbound::REMAP_LO, inbound::REMAP_EN);
    let mut w = Window::new(bridge);
    w.open();
    w.close();
    assert_eq!(w.bridge().regs[&inbound::BAR_LO], 0, "size 0: no address");
    assert_eq!(w.bridge().regs[&inbound::REMAP_LO], 0, "not enabled");
}

// ---- the RGMII delays of the PHY ----

/// A PHY with the shadow registers of the Broadcom parts behind the management port.
struct ShadowPhy {
    port: Model,
    aux: u16,
    clk: u16,
    select_aux: u16,
    select_clk: u16,
    writes: u32,
}

impl Bus for ShadowPhy {
    fn read(&self, offset: usize) -> u32 {
        if offset == PHYMNTNC {
            return u32::from(self.port_data());
        }
        if offset == NETSR {
            return NETSR_PHY_IDLE;
        }
        0
    }
    fn write(&mut self, offset: usize, value: u32) {
        if offset != PHYMNTNC {
            return;
        }
        let reg = value >> PHYMNTNC_REG_SHIFT & 0x1f;
        let data = value as u16;
        if value >> 28 & 3 == 1 {
            self.writes += 1;
            match reg {
                0x18 if data & 0x8000 != 0 => self.aux = data & 0x7ff8,
                0x18 => self.select_aux = data >> 12 & 7,
                0x1c if data & 0x8000 != 0 => self.clk = data & 0x3ff,
                0x1c => self.select_clk = data >> 10 & 0x1f,
                _ => {}
            }
        } else {
            self.port.regs.insert(
                PHYMNTNC,
                match reg {
                    0x18 if self.select_aux == 7 => u32::from(self.aux),
                    0x1c if self.select_clk == 3 => u32::from(self.clk),
                    _ => 0,
                },
            );
        }
    }
    fn pause_us(&self, _: u32) {}
}

impl ShadowPhy {
    fn port_data(&self) -> u16 {
        self.port.regs.get(&PHYMNTNC).copied().unwrap_or(0) as u16
    }
}

#[test]
fn the_rgmii_delays_set_their_bit_and_keep_the_rest_of_each_shadow_register() {
    let mut p = ShadowPhy {
        port: Model::new(),
        aux: 0x0430,
        clk: 0x00a5,
        select_aux: 0,
        select_clk: 0,
        writes: 0,
    };
    assert_eq!(phy::set_rgmii_delays(&mut p, 1, true, true), Ok(4));
    assert_eq!(p.aux, 0x0430 | 0x0200);
    assert_eq!(p.clk, 0x00a5 | 0x0200);
    assert_eq!(p.writes, 4);
    assert_eq!(phy::set_rgmii_delays(&mut p, 1, false, false), Ok(4));
    assert_eq!(p.aux, 0x0430);
    assert_eq!(p.clk, 0x00a5);
}

// ---- the link to the RP1 ----

fn bridge_of(status: u32, base_limit: u32, base_hi: u32) -> FakeBridge {
    FakeBridge {
        regs: BTreeMap::from([
            (inbound::PCIE_STATUS, status),
            (inbound::WIN0_BASE_LIMIT, base_limit),
            (inbound::WIN0_BASE_HI, base_hi),
        ]),
    }
}

#[test]
fn the_rp1_is_refused_behind_a_dead_link_or_a_moved_window() {
    use inbound::{Unreachable, reachable};
    assert_eq!(reachable(&bridge_of(0x30, 0x3ff0_0000, 0x1c)), Ok(()));
    for status in [0, 0x10, 0x20] {
        assert_eq!(
            reachable(&bridge_of(status, 0x3ff0_0000, 0x1c)),
            Err(Unreachable::LinkDown(status))
        );
    }
    assert_eq!(
        reachable(&bridge_of(0x30, 0x3ff0_0000, 0x1f)),
        Err(Unreachable::WrongWindow(0x1f_0000_0000))
    );
    assert!(reachable(&bridge_of(!0, !0, !0)).is_err());
}

#[test]
fn registers_that_read_all_ones_are_refused_and_bound_no_loop() {
    let mut m = Model::new();
    m.regs.insert(MODULE_ID, !0);
    assert_eq!(up::caps(&m), Err(up::Error::NotAGem(!0)));
    let mut m = Model::new();
    m.regs.insert(CFG8, !0);
    let caps = up::caps(&m).unwrap();
    assert_eq!((caps.screeners1, caps.screeners2), (16, 32));
}

#[test]
fn the_counters_of_slots_wrap() {
    let mut m = Model::new();
    let mut r = rings();
    r.init(&mut m);
    r.start_counts_at(u32::MAX - 1);
    assert_eq!((r.rx_free(), r.tx_free()), (SLOTS, SLOTS));
    for n in 0..4 {
        assert!(r.tx_push(&mut m, 256 + n, 60));
        assert!(r.rx_give(&mut m, n));
    }
    assert_eq!((r.rx_free(), r.tx_free()), (SLOTS - 4, SLOTS - 4));
}

// ---- faults and the restart of the path ----

/// A controller brought up over the model: the model, its two views and the rings.
struct Running {
    model: Rc<RefCell<Model>>,
    bus: Shared,
    mem: Shared,
    rings: Rings,
    up: up::Up,
}

fn brought_up() -> Running {
    let model = Rc::new(RefCell::new(Model::new()));
    let log = model.borrow().log.clone();
    let mut bus = Shared(model.clone());
    let mut mem = Shared(model.clone());
    let mut window = LoggedWindow { log };
    let mut rings = rings();
    let up = up::bring_up(
        &mut bus,
        &mut mem,
        &mut window,
        &mut rings,
        &setup(),
        0..RX_BUFFERS,
    )
    .unwrap();
    model.borrow_mut().eager = true;
    Running {
        model,
        bus,
        mem,
        rings,
        up,
    }
}

impl Running {
    fn send(&mut self, n: u16, seed: u8) -> Vec<u8> {
        let f = frame(100, seed);
        self.model.borrow_mut().cpu_write(n, HDR_LEN, &f);
        assert!(self.rings.tx_push(&mut self.mem, n, f.len()));
        self.up.start_tx(&mut self.bus);
        f
    }

    fn restart(&mut self, buffers: impl Iterator<Item = u16>) {
        self.up
            .restart(&mut self.bus, &mut self.mem, &mut self.rings, buffers)
            .unwrap();
    }

    fn receive(&mut self, seed: u8) -> Option<u16> {
        let f = frame(80, seed);
        assert!(self.model.borrow_mut().dev_rx(&f));
        let rx = self.rings.rx_take(&mut self.mem)?;
        assert!(rx.ok);
        let got = self.model.borrow_mut().cpu_read(rx.n, HDR_LEN, rx.len);
        assert_eq!(got, f);
        Some(rx.n)
    }
}

#[test]
fn a_failed_send_stops_the_transmitter_until_the_path_is_restarted() {
    for bits in [TXD_RLIMIT, TXD_CORRUPT, TXD_LCOLL] {
        let mut run = brought_up();
        run.up.enable_interrupts(&mut run.bus);
        run.send(256, 1);
        assert!(run.rings.tx_reap(&mut run.mem).unwrap().ok);
        run.model.borrow_mut().fail_tx = Some(bits);
        run.send(257, 2);
        assert!(!run.rings.tx_reap(&mut run.mem).unwrap().ok, "{bits:#x}");
        run.send(258, 3);
        assert!(run.rings.tx_reap(&mut run.mem).is_none(), "stopped");
        assert_eq!(run.rings.tx_abandon(), Some(258));
        assert_eq!(run.rings.tx_abandon(), None);
        run.model.borrow_mut().regs.remove(&IER);
        run.restart(0..RX_BUFFERS);
        assert_eq!(run.model.borrow().regs[&IER], IXR_TAKEN);
        let f = run.send(259, 4);
        assert!(run.rings.tx_reap(&mut run.mem).unwrap().ok);
        assert_eq!(run.model.borrow().sent.last(), Some(&f));
    }
}

#[test]
fn a_restart_keeps_the_buffers_the_program_holds_and_receives_from_the_first_slot() {
    let mut run = brought_up();
    // Ten frames taken and not given back, then the restart.
    let held: Vec<u16> = (0..10).map(|i| run.receive(i).unwrap()).collect();
    run.restart((0..RX_BUFFERS).filter(|n| !held.contains(n)));
    assert_eq!(run.rings.rx_free(), held.len());
    // Every given slot takes a frame, and the next one finds no buffer.
    for i in 0..RX_BUFFERS as usize - held.len() {
        let n = run.receive(i as u8).unwrap();
        assert!(!held.contains(&n));
    }
    assert!(!run.model.borrow_mut().dev_rx(&frame(80, 1)));
    // A buffer the program gives back fills the next slot and the controller goes on there.
    assert!(run.rings.rx_give(&mut run.mem, held[0]));
    assert_eq!(run.receive(9), Some(held[0]));
}

#[test]
fn a_link_that_comes_up_at_another_speed_changes_the_configuration() {
    // Catches break-speed-kept.
    let mut run = brought_up();
    let before = run.model.borrow().regs[&NETCFG];
    up::set_speed(
        &mut run.bus,
        Speed {
            mbit: 100,
            duplex: Duplex::Full,
        },
    );
    let after = run.model.borrow().regs[&NETCFG];
    assert_eq!(after, before & !NETCFG_1000);
    assert_eq!(
        after & (NETCFG_100 | NETCFG_1000 | NETCFG_FDEN),
        NETCFG_100 | NETCFG_FDEN
    );
}

#[test]
fn a_transmitter_that_stays_busy_is_not_restarted_and_the_rings_are_left() {
    let mut run = brought_up();
    run.send(256, 1);
    run.model.borrow_mut().regs.insert(TXSR, TXSR_TXGO);
    let before = run.model.borrow().ring.clone();
    assert!(run.up.halt(&mut run.bus).is_err());
    assert_eq!(run.model.borrow().ring, before);
    let regs = run.model.borrow().regs[&NETCTL];
    assert_eq!(regs & (NETCTL_RXEN | NETCTL_TXEN), 0);
}
