// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The data path of one queue pair: the submission and completion queues of
//! sending and of receiving in the host's memory (the queue of sending lies in the
//! device with LLQ, `llq`), the descriptors and the doorbells. The numbers are definitions of `ena_eth_io_defs.h`
//! (FreeBSD `sys/contrib/ena-com/ena_defs/`, DPDK
//! `drivers/net/ena/base/ena_defs/`, BSD-3-Clause, see `NOTICE`): the sizes
//! of the four descriptors, the bits of their words and the offsets of their
//! fields (sums of the header's field sizes). The logic is this library's own.
//!
//! The owner of the pair (the switch thread of `netd`) holds an `Io`. The
//! admin side (`Ena`) makes the queues and hands over what the device told
//! it (`Info`); the owner touches the rings and the doorbells alone and never
//! waits: every call makes at most one register access.

use crate::device::{Platform, Region};
use crate::llq;

/// The entries of each queue: all four are this deep, so a queue never holds
/// more than the buffers its pair owns.
pub const DEPTH: u16 = 256;
/// The bytes of a descriptor of sending and of receiving, of a completion of
/// sending and of a completion of receiving (`ena_eth_io_tx_desc`,
/// `ena_eth_io_rx_desc`, `ena_eth_io_tx_cdesc`, `ena_eth_io_rx_cdesc_base`).
pub const TX_DESC: usize = 16;
pub const RX_DESC: usize = 16;
pub const TX_CDESC: usize = 8;
pub const RX_CDESC: usize = 16;
/// The size of a completion of each kind in 32-bit words, which CREATE_CQ takes.
pub const TX_CDESC_WORDS: u8 = (TX_CDESC / 4) as u8;
pub const RX_CDESC_WORDS: u8 = (RX_CDESC / 4) as u8;

/// Where the queues lie in the driver's region: after the admin structures
/// (`device::ADMIN_BYTES`), 16 KiB in all.
pub const IO_AT: usize = 0x4000;
pub const TX_SQ_AT: usize = IO_AT;
pub const TX_CQ_AT: usize = TX_SQ_AT + DEPTH as usize * TX_DESC;
pub const RX_SQ_AT: usize = IO_AT + 0x2000;
pub const RX_CQ_AT: usize = RX_SQ_AT + DEPTH as usize * RX_DESC;
pub const IO_END: usize = RX_CQ_AT + DEPTH as usize * RX_CDESC;
const _: () = assert!(TX_CQ_AT + DEPTH as usize * TX_CDESC <= RX_SQ_AT);
const _: () = assert!(IO_END == IO_AT + 0x4000);
const _: () = assert!(IO_AT >= crate::device::ADMIN_BYTES);
/// The bytes of the rings, and the 64-bit stores that zero them.
pub const IO_BYTES: usize = IO_END - IO_AT;
pub const IO_STORES: u32 = (IO_BYTES / 8) as u32;

// ena_eth_io_tx_desc: `len_ctrl` at 0, `meta_ctrl` at 4, `buff_addr_lo` at 8,
// `buff_addr_hi_hdr_sz` at 12.
pub const TX_LEN_MASK: u32 = 0xFFFF;
pub const TX_REQ_ID_HI_SHIFT: u32 = 16;
pub const TX_REQ_ID_HI_MASK: u32 = 0x3F << 16;
pub const TX_META_DESC: u32 = 1 << 23;
pub const TX_PHASE_SHIFT: u32 = 24;
pub const TX_FIRST: u32 = 1 << 26;
pub const TX_LAST: u32 = 1 << 27;
pub const TX_COMP_REQ: u32 = 1 << 28;
pub const TX_REQ_ID_LO_SHIFT: u32 = 22;
pub const TX_REQ_ID_LO_MASK: u32 = 0x3FF << 22;
pub const TX_ADDR_HI_MASK: u32 = 0xFFFF;
pub const TX_HEADER_LENGTH_SHIFT: u32 = 24;

// ena_eth_io_tx_cdesc: `req_id` (16 bits) at 0, `status` at 2, `flags` at 3
// (the phase in bit 0), `sub_qid` at 4, `sq_head_idx` at 6.
pub const TX_CDESC_REQ_ID: usize = 0;
pub const TX_CDESC_STATUS: usize = 2;
pub const TX_CDESC_FLAGS: usize = 3;
pub const TX_CDESC_PHASE: u8 = 1;

// ena_eth_io_rx_desc: `length` (16 bits) at 0, `ctrl` at 3, `req_id` (16
// bits) at 4, `buff_addr_lo` at 8, `buff_addr_hi` (16 bits) at 12.
pub const RX_DESC_LENGTH: usize = 0;
pub const RX_DESC_CTRL: usize = 3;
pub const RX_DESC_REQ_ID: usize = 4;
pub const RX_DESC_ADDR_LO: usize = 8;
pub const RX_DESC_ADDR_HI: usize = 12;
pub const RX_CTRL_PHASE: u8 = 1;
pub const RX_CTRL_FIRST: u8 = 1 << 2;
pub const RX_CTRL_LAST: u8 = 1 << 3;
pub const RX_CTRL_COMP_REQ: u8 = 1 << 4;

// ena_eth_io_rx_cdesc_base: `status` (32 bits) at 0, `length` (16 bits) at 4,
// `req_id` (16 bits) at 6, `hash` at 8, `sub_qid` at 12, `offset` at 14.
pub const RX_CDESC_STATUS: usize = 0;
pub const RX_CDESC_LENGTH: usize = 4;
pub const RX_CDESC_REQ_ID: usize = 6;
pub const RX_CDESC_HASH: usize = 8;
pub const RX_CDESC_OFFSET: usize = 14;
pub const RX_STATUS_L3_CSUM_ERR: u32 = 1 << 13;
pub const RX_STATUS_L4_CSUM_ERR: u32 = 1 << 14;
pub const RX_STATUS_IPV4_FRAG: u32 = 1 << 15;
pub const RX_STATUS_L4_CSUM_CHECKED: u32 = 1 << 16;
pub const RX_STATUS_PHASE: u32 = 1 << 24;
pub const RX_STATUS_FIRST: u32 = 1 << 26;
pub const RX_STATUS_LAST: u32 = 1 << 27;

// ena_eth_io_intr_reg, the word a CQ's unmask register takes.
pub const INTR_UNMASK: u32 = 1 << 30;
pub const INTR_NO_MODERATION_UPDATE: u32 = 1 << 31;

/// What the device told the admin side about the pair: the doorbells and the
/// registers of the completion queues, as offsets in BAR 0.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Info {
    pub tx_db: u32,
    pub rx_db: u32,
    pub tx_cq_head_db: u32,
    pub rx_cq_head_db: u32,
    pub rx_unmask: u32,
    /// The queue of sending lies in the device (`llq`), when the owner made it so.
    pub llq: Option<llq::Info>,
}

/// The buffers: `net` object of 512 buffers of `BUFFER_LEN` bytes, mapped at
/// `va` and addressed by the device at `pa`. A frame lies `HDR_LEN` bytes
/// into its buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Buffers {
    pub va: usize,
    pub pa: u64,
    pub count: u16,
}

/// The bytes of one buffer, and the bytes before a frame in it.
pub const BUFFER_LEN: usize = 2048;
pub const HDR_LEN: usize = 12;

impl Buffers {
    /// The device's address of the frame area of buffer `n`.
    pub fn frame_pa(&self, n: u16) -> u64 {
        self.pa + n as u64 * BUFFER_LEN as u64 + HDR_LEN as u64
    }

    pub fn top(&self) -> u64 {
        self.pa + self.count as u64 * BUFFER_LEN as u64
    }
}

/// One completion of receiving: the buffer, the bytes of the frame in it (after
/// `HDR_LEN`), whether the device checked the sum of the segment and found it
/// good (the device says it on the last descriptor of a frame), whether the
/// frame took more than one descriptor (`whole` is false), and which of its
/// descriptors this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rx {
    pub n: u16,
    pub len: u16,
    pub sum_ok: bool,
    pub whole: bool,
    pub first: bool,
    pub last: bool,
}

/// The longest frame the driver carries: the MTU of a jumbo wire and the
/// Ethernet header.
pub const JUMBO_FRAME: usize = JUMBO_MTU as usize + 14;
/// The MTU of the jumbo wire of a VPC.
pub const JUMBO_MTU: u32 = 9001;
/// The bytes of a frame one buffer of receiving holds.
pub const PIECE_LEN: usize = BUFFER_LEN - HDR_LEN;
/// The buffers a frame of `JUMBO_FRAME` bytes takes at most (a frame of the device is cut
/// into pieces of `PIECE_LEN`, and a piece of a longer one is dropped).
pub const PIECES_MAX: usize = JUMBO_FRAME.div_ceil(PIECE_LEN);
const _: () = assert!(PIECES_MAX == 5);

/// The buffers of one frame in the order of the wire: each with the bytes the device put in it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pieces {
    pub n: [u16; PIECES_CAP],
    pub len: [u16; PIECES_CAP],
    pub count: usize,
}

/// A list of pieces has room for one more than a frame takes, so that the piece that shows the
/// frame is too long is in the list that goes back.
const PIECES_CAP: usize = PIECES_MAX + 1;

impl Pieces {
    /// The bytes of the frame.
    pub fn total(&self) -> usize {
        self.len[..self.count].iter().map(|&l| usize::from(l)).sum()
    }

    /// The buffers, in order.
    pub fn buffers(&self) -> &[u16] {
        &self.n[..self.count]
    }

    fn push(&mut self, n: u16, len: u16) {
        self.n[self.count] = n;
        self.len[self.count] = len;
        self.count += 1;
    }

    fn one(n: u16, len: u16) -> Pieces {
        let mut p = Pieces::default();
        p.push(n, len);
        p
    }
}

/// What `Io::rx_frame` took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Taken {
    /// No whole frame is in the queue yet (the pieces of one that waits for its last stay with the pair).
    Empty,
    /// A frame, whole, in these buffers; `sum_ok` is the device's word on its last descriptor.
    Frame { pieces: Pieces, sum_ok: bool },
    /// Buffers of a frame the pair does not carry (more pieces than `PIECES_MAX`): the owner
    /// gives them back.
    Dropped(Pieces),
}

/// How a queue of the pair and the device disagree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bad {
    /// A completion names a request the pair does not hold, or the pieces of a frame come in
    /// an order the device never gives (a continuation with no first piece, a first piece
    /// inside a frame, a piece longer than its buffer).
    Unknown,
}

/// The queues of the pair as the owner sees them: the tails and the phases
/// the driver writes with, the heads and the phases it reads with.
pub struct Io<P: Platform> {
    p: P,
    mem: Region,
    bufs: Buffers,
    info: Info,
    tx_tail: u16,
    tx_phase: u8,
    tx_head: u16,
    tx_head_phase: u8,
    rx_tail: u16,
    rx_phase: u8,
    rx_head: u16,
    rx_head_phase: u8,
    /// The tail last written to each doorbell.
    tx_rung: u16,
    rx_rung: u16,
    /// The completions taken since the head was last written to the device.
    tx_unreported: u16,
    rx_unreported: u16,
    /// The descriptors of each queue the device has not completed.
    tx_out: u16,
    rx_out: u16,
    /// The descriptors each frame of sending took, by the number of its first buffer: 0 for a
    /// buffer that is not in the queue.
    tx_descs: [u8; MAX_BUFFERS],
    /// The pieces of the frame of receiving whose last descriptor has not come, and whether the
    /// pieces that follow belong to a frame being dropped.
    rx_run: Pieces,
    rx_discard: bool,
    /// The queue of sending in the device: the window of its lines, what the device accepted,
    /// the lines it may take before the next doorbell, and the meta descriptor it holds.
    llq: Option<LlqTx>,
}

/// What the queue of sending needs when it lies in the device.
struct LlqTx {
    window: llq::Window,
    info: llq::Info,
    burst_left: u16,
    /// The meta descriptor the device holds for the next frames (`word2`), when it caches it.
    meta: Option<u32>,
}

/// What the device is asked to do with the sums of a frame (the meta descriptor and the flags of
/// the first descriptor, `ena_eth_io_tx_desc`): the lengths of the headers, from the first byte
/// of the frame.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TxSum {
    /// The bytes of the Ethernet header: where the IP header starts.
    pub l3_off: u8,
    /// The bytes of the IP header.
    pub l3_len: u8,
    /// The bytes of the TCP or UDP header, in words of 4 (TCP: the data offset, UDP: 2).
    pub l4_words: u8,
    /// The device writes the sum of the IPv4 header.
    pub l3_sum: bool,
    /// The device writes the sum of the TCP or UDP segment, pseudo-header included.
    pub l4: Option<L4>,
    /// The frame is IPv4 with the DF flag, or IPv6.
    pub df: bool,
    /// The checksum field of the segment holds the sum of the pseudo-header already
    /// (`l4_csum_partial`): the device does not make it itself and adds the segment to the field.
    /// Clear, the device sums the pseudo-header from the IP header and the field would count twice.
    pub l4_partial: bool,
}

/// The protocol of the segment the device sums.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum L4 {
    Tcp,
    Udp,
}

/// A frame of sending for the queue in the device: its header (copied into the line, at most
/// `llq::Config::header_max` bytes), the rest of it as the device reads it (the address the
/// device uses and the bytes of each piece, in the order of the wire), and what is asked of the
/// device.
#[derive(Clone, Copy, Debug)]
pub struct Push<'a> {
    pub header: &'a [u8],
    pub body: &'a [(u64, u16)],
    /// The number the completion carries back.
    pub req: u16,
    pub sum: TxSum,
}

/// The lines of the queue in the device that frames of the zero-copy path leave free.
pub const ZC_RESERVE_LINES: usize = 32;

/// The most pieces of body a frame of the queue in the device has.
pub const BODY_MAX: usize = 8;

/// The most buffers a pair has (the object `net` holds 512).
pub const MAX_BUFFERS: usize = 512;

/// The heads of the completion queues are told to the device after this many
/// completions (half a queue), so that it knows the room it has.
const HEAD_EVERY: u16 = DEPTH / 2;

impl<P: Platform> Io<P> {
    /// The pair over `mem` (its queues zeroed, from `IO_AT`) and `bufs`, as the
    /// device `info` says.
    ///
    /// # Safety
    ///
    /// `mem.va` and `bufs.va` are valid, writable memory for the lengths they
    /// say for as long as the value lives; the device reads and writes `mem`
    /// at `mem.pa` and the buffers at `bufs.pa`, and nothing else touches the
    /// queues.
    pub unsafe fn new(p: P, mem: Region, bufs: Buffers, info: Info) -> Io<P> {
        assert!(usize::from(bufs.count) <= MAX_BUFFERS);
        let window = p.llq_window();
        Io {
            p,
            mem,
            bufs,
            info,
            tx_tail: 0,
            tx_phase: 1,
            tx_head: 0,
            tx_head_phase: 1,
            rx_tail: 0,
            rx_phase: 1,
            rx_head: 0,
            rx_head_phase: 1,
            tx_rung: 0,
            rx_rung: 0,
            tx_unreported: 0,
            rx_unreported: 0,
            tx_out: 0,
            rx_out: 0,
            tx_descs: [0; MAX_BUFFERS],
            rx_run: Pieces::default(),
            rx_discard: false,
            llq: match (info.llq, window) {
                (Some(info), Some(window)) => Some(LlqTx {
                    window,
                    info,
                    burst_left: info.config.burst,
                    meta: None,
                }),
                _ => None,
            },
        }
    }

    /// What the queue of sending in the device was made with, or None for a queue in the
    /// host's memory.
    pub fn llq(&self) -> Option<llq::Info> {
        self.llq.as_ref().map(|l| l.info)
    }

    /// The device's address of the frame area of buffer `n`.
    pub fn frame_pa(&self, n: u16) -> u64 {
        self.bufs.frame_pa(n)
    }

    pub fn platform(&self) -> &P {
        &self.p
    }

    fn at(&self, offset: usize) -> *mut u8 {
        (self.mem.va + offset) as *mut u8
    }

    fn put32(&self, offset: usize, value: u32) {
        // SAFETY: the offsets are inside the rings (`IO_END` is within the
        // region the caller promised) and word aligned; the device reads the
        // queues, so the store is volatile.
        unsafe { core::ptr::write_volatile(self.at(offset).cast::<u32>(), value) }
    }

    fn put16(&self, offset: usize, value: u16) {
        // SAFETY: as for `put32`.
        unsafe { core::ptr::write_volatile(self.at(offset).cast::<u16>(), value) }
    }

    fn put8(&self, offset: usize, value: u8) {
        // SAFETY: as for `put32`.
        unsafe { core::ptr::write_volatile(self.at(offset), value) }
    }

    fn get8(&self, offset: usize) -> u8 {
        // SAFETY: as for `put32`; the device writes the completions.
        unsafe { core::ptr::read_volatile(self.at(offset)) }
    }

    fn get16(&self, offset: usize) -> u16 {
        // SAFETY: as for `get8`, and the offsets are even.
        unsafe { core::ptr::read_volatile(self.at(offset).cast::<u16>()) }
    }

    fn get32(&self, offset: usize) -> u32 {
        // SAFETY: as for `get8`, and the offsets are multiples of 4.
        unsafe { core::ptr::read_volatile(self.at(offset).cast::<u32>()) }
    }

    /// Descriptors of receiving the device holds.
    pub fn rx_held(&self) -> u16 {
        self.rx_out
    }

    /// Descriptors of sending the device holds (submitted and waiting for their completions).
    pub fn tx_held(&self) -> u16 {
        self.tx_out
    }

    /// Puts buffer `n` in the queue of receiving, for a frame of up to
    /// `BUFFER_LEN - HDR_LEN` bytes. False when the queue holds `DEPTH` of them
    /// already or `n` is no buffer.
    pub fn rx_give(&mut self, n: u16) -> bool {
        if self.rx_out >= DEPTH || n >= self.bufs.count {
            return false;
        }
        let slot = usize::from(self.rx_tail % DEPTH);
        let at = RX_SQ_AT + slot * RX_DESC;
        let pa = self.bufs.frame_pa(n);
        self.put16(at + RX_DESC_LENGTH, (BUFFER_LEN - HDR_LEN) as u16);
        self.put16(at + RX_DESC_REQ_ID, n);
        self.put32(at + RX_DESC_ADDR_LO, pa as u32);
        self.put16(at + RX_DESC_ADDR_HI, (pa >> 32) as u16);
        // The control byte, with the phase, last: the device owns the entry
        // once the phase it waits for is there.
        let ctrl = if cfg!(feature = "break-rx-phase") {
            RX_CTRL_FIRST | RX_CTRL_LAST | RX_CTRL_COMP_REQ
        } else {
            self.rx_phase | RX_CTRL_FIRST | RX_CTRL_LAST | RX_CTRL_COMP_REQ
        };
        self.put8(at + RX_DESC_CTRL, ctrl);
        self.rx_tail = self.rx_tail.wrapping_add(1);
        if self.rx_tail.is_multiple_of(DEPTH) {
            self.rx_phase ^= 1;
        }
        self.rx_out += 1;
        true
    }

    /// Whether the doorbell of receiving is behind the tail.
    pub fn rx_bell_due(&self) -> bool {
        self.rx_rung != self.rx_tail
    }

    /// Tells the device the tail of receiving, once: after the descriptors are
    /// in memory. One register access, or none when the device knows it.
    pub fn rx_bell(&mut self) -> bool {
        if !self.rx_bell_due() {
            return false;
        }
        self.p.wmb();
        self.p.write32(self.info.rx_db, u32::from(self.rx_tail));
        self.rx_rung = self.rx_tail;
        true
    }

    /// Puts the frame of `len` bytes in buffer `n` (after `HDR_LEN`) in the
    /// queue of sending. False for a full queue, a length the descriptor does
    /// not hold, or a buffer that is none.
    pub fn tx_submit(&mut self, n: u16, len: u16) -> bool {
        self.tx_submit_chain(&[(n, len)])
    }

    /// Puts a frame that lies in several buffers in the queue of sending, one descriptor for
    /// each: `pieces` are the buffers and the bytes of the frame in each (after `HDR_LEN`), in
    /// the order of the wire. The first descriptor carries the first-piece flag and the
    /// request of the completion (the number of the first buffer), the last the last-piece
    /// flag; the device completes the frame once, and the completion frees every descriptor.
    /// False for a queue that has no room for all of them, no piece or more than `PIECES_MAX`,
    /// an empty or too long piece, a buffer that is none or one that is in the queue already.
    pub fn tx_submit_chain(&mut self, pieces: &[(u16, u16)]) -> bool {
        self.tx_submit_chain_with(pieces, TxSum::default())
    }

    /// `tx_submit_chain` with the sums asked of the device: only the queue in the device takes
    /// them (false for a queue in the host's memory when `sum` asks for any).
    pub fn tx_submit_chain_with(&mut self, pieces: &[(u16, u16)], sum: TxSum) -> bool {
        let k = pieces.len();
        if k == 0
            || k > PIECES_MAX
            || usize::from(self.tx_out) + k > usize::from(DEPTH)
            || pieces
                .iter()
                .any(|&(n, len)| n >= self.bufs.count || len == 0 || usize::from(len) > PIECE_LEN)
            || self.tx_descs[usize::from(pieces[0].0)] != 0
        {
            return false;
        }
        if self.llq.is_some() {
            return self.tx_submit_llq_with(pieces, sum);
        }
        if sum != TxSum::default() {
            return false;
        }
        let req = u32::from(pieces[0].0);
        for (i, &(n, len)) in pieces.iter().enumerate() {
            let slot = usize::from(self.tx_tail % DEPTH);
            let at = TX_SQ_AT + slot * TX_DESC;
            let pa = self.bufs.frame_pa(n);
            let phase = if cfg!(feature = "break-tx-phase") {
                0
            } else {
                u32::from(self.tx_phase)
            };
            let mut len_ctrl = u32::from(len) & TX_LEN_MASK | phase << TX_PHASE_SHIFT;
            let mut meta = 0;
            if i == 0 {
                // The first descriptor names the request of the whole frame, and only it asks
                // for the completion.
                len_ctrl |=
                    (req >> 10) << TX_REQ_ID_HI_SHIFT & TX_REQ_ID_HI_MASK | TX_FIRST | TX_COMP_REQ;
                meta = (req << TX_REQ_ID_LO_SHIFT) & TX_REQ_ID_LO_MASK;
            }
            if i + 1 == k {
                len_ctrl |= TX_LAST;
            }
            self.put32(at + 4, meta);
            self.put32(at + 8, pa as u32);
            self.put32(at + 12, (pa >> 32) as u32 & TX_ADDR_HI_MASK);
            // The word with the phase last.
            self.put32(at, len_ctrl);
            self.tx_tail = self.tx_tail.wrapping_add(1);
            if self.tx_tail.is_multiple_of(DEPTH) {
                self.tx_phase ^= 1;
            }
        }
        self.tx_descs[usize::from(pieces[0].0)] = k as u8;
        self.tx_out += k as u16;
        true
    }

    pub fn tx_bell_due(&self) -> bool {
        self.tx_rung != self.tx_tail
    }

    /// Tells the device the tail of sending, once. With the queue in the device the tail counts
    /// lines, and the barrier `dmb oshst` comes after the stores to the window and before the
    /// write of the doorbell (kernel decision llq, 2026-12-18): the stores are merged and the
    /// doorbell is a write to another page of the same function, and only the barrier keeps them
    /// in that order.
    pub fn tx_bell(&mut self) -> bool {
        if !self.tx_bell_due() {
            return false;
        }
        if !(self.llq.is_some() && cfg!(feature = "break-llq-no-wmb")) {
            self.p.wmb();
        }
        self.publish_tx();
        true
    }

    /// Both descriptor streams are complete before rx_bell's write barrier.
    /// Only the RX register write intervenes. Neither queue depends on the
    /// other's tail. A lone TX and mid-burst LLQ flushes keep their barrier.
    pub fn paired_bells(&mut self) -> (bool, bool) {
        let rx = self.rx_bell();
        if rx && self.llq.is_some() && self.tx_bell_due() {
            self.publish_tx();
            (true, true)
        } else {
            (rx, self.tx_bell())
        }
    }

    fn publish_tx(&mut self) {
        self.p.write32(self.info.tx_db, u32::from(self.tx_tail));
        self.tx_rung = self.tx_tail;
        if let Some(l) = self.llq.as_mut() {
            l.burst_left = l.info.config.burst;
        }
    }

    #[cfg(test)]
    pub(crate) fn publish_without_barrier_for_test(&mut self) {
        self.publish_tx();
    }

    /// Puts a frame in the queue of sending that lies in the device (`llq`): the lines go to the
    /// window, in the order of the queue, and no doorbell rings (`tx_bell`) except the one the
    /// device's limit of a burst asks for before the lines that would pass it. The first line
    /// holds the meta descriptor (when the device wants one), the first descriptor and the
    /// header; the descriptors of the pieces of the body after the first go in the lines that
    /// follow. False when the queue has no room, the header is longer than a line holds, there
    /// is no queue in the device, or the frame has more than `BODY_MAX` pieces or an empty one.
    pub fn tx_push(&mut self, push: &Push<'_>) -> bool {
        self.tx_push_keeping(push, 0)
    }

    /// `tx_push` for a frame whose body the device reads from the cells of a consumer: it leaves
    /// `ZC_RESERVE_LINES` of the queue free, so that the frames of the stack and of the copy path
    /// find room whatever the consumers hold (a large frame takes two lines or more).
    pub fn tx_push_zc(&mut self, push: &Push<'_>) -> bool {
        let keep = if cfg!(feature = "break-llq-no-reserve") {
            0
        } else {
            ZC_RESERVE_LINES
        };
        self.tx_push_keeping(push, keep)
    }

    fn tx_push_keeping(&mut self, push: &Push<'_>, keep: usize) -> bool {
        let Some(l) = self.llq.as_ref() else {
            return false;
        };
        let cfg = l.info.config;
        if push.header.len() > cfg.header_max()
            || push.body.len() > BODY_MAX
            || push.body.iter().any(|&(_, len)| len == 0)
            || push.header.is_empty() && push.body.is_empty()
            || usize::from(push.req) >= MAX_BUFFERS
            || self.tx_descs[usize::from(push.req)] != 0
        {
            return false;
        }
        let meta_word = u32::from(push.sum.l3_len)
            | u32::from(push.sum.l3_off) << 8
            | u32::from(push.sum.l4_words & 0x3F) << 16;
        let (meta_cached, burst_left) = (l.meta, l.burst_left);
        let meta_needed = cfg.meta_every_frame || meta_cached != Some(meta_word);
        // The first descriptor takes the first piece of the body, so a frame with no body has
        // one descriptor with no bytes.
        let descs = usize::from(meta_needed) + push.body.len().max(1);
        let lines = cfg.lines_for(descs);
        // A frame longer in lines than the burst the device takes between two doorbells cannot
        // be announced whole: it is refused (the owner sends it by the copy of the host's queue
        // or drops it).
        if usize::from(self.tx_out) + lines + keep > usize::from(DEPTH)
            || cfg.burst > 0 && lines > usize::from(cfg.burst)
        {
            return false;
        }
        // A burst: the device takes `burst` lines between two doorbells.
        if cfg.burst > 0 && lines > usize::from(burst_left) && !cfg!(feature = "break-llq-burst") {
            self.tx_bell();
        }
        let mut list = [[0u32; 4]; 2 + BODY_MAX];
        let mut count = 0;
        let phase_of = |line: usize| -> u32 {
            u32::from(((usize::from(self.tx_tail) + line) / usize::from(DEPTH)).is_multiple_of(2))
        };
        if meta_needed {
            // The meta descriptor: first of the frame, its words as ena_com_create_meta makes them.
            list[0] = [
                TX_META_DESC
                    | 1 << 14
                    | 1 << 20
                    | 1 << 21
                    | TX_FIRST
                    | phase_of(0) << TX_PHASE_SHIFT,
                0,
                meta_word,
                0,
            ];
            count = 1;
        }
        let first = count;
        let sum = push.sum;
        let (l3, l4) = (
            if sum.l3_sum || sum.l4.is_some() {
                8u32
            } else {
                0
            },
            match sum.l4 {
                Some(L4::Tcp) => 12u32,
                Some(L4::Udp) => 13,
                None => 0,
            },
        );
        let req = u32::from(push.req);
        let pieces = push.body.len().max(1);
        for i in 0..pieces {
            let (pa, len) = push.body.get(i).copied().unwrap_or((0, 0));
            // The line this descriptor lies in decides its phase.
            let at = count;
            let line = if at < llq::BEFORE {
                0
            } else {
                1 + (at - llq::BEFORE) / cfg.per_line()
            };
            let mut w0 = u32::from(len) | phase_of(line) << TX_PHASE_SHIFT;
            let mut w1 = 0;
            let mut w3 = (pa >> 32) as u32 & TX_ADDR_HI_MASK;
            if i == 0 {
                w0 |= (req >> 10) << TX_REQ_ID_HI_SHIFT & TX_REQ_ID_HI_MASK | TX_COMP_REQ;
                if !meta_needed {
                    w0 |= TX_FIRST;
                }
                w1 = req << TX_REQ_ID_LO_SHIFT & TX_REQ_ID_LO_MASK
                    | l3
                    | u32::from(sum.df) << 4
                    | l4 << 8
                    | u32::from(sum.l3_sum) << 13
                    | u32::from(sum.l4.is_some()) << 14
                    | u32::from(sum.l4_partial && !cfg!(feature = "break-llq-no-partial")) << 17;
                w3 |= (push.header.len() as u32) << TX_HEADER_LENGTH_SHIFT;
            }
            if i + 1 == pieces {
                w0 |= TX_LAST;
            }
            list[count] = [w0, w1, pa as u32, w3];
            count += 1;
        }
        debug_assert!(count > first);
        // The lines, each written whole and in order.
        let words = usize::from(cfg.entry) / 8;
        let mut next = 0;
        for line in 0..lines {
            let mut buf = [0u64; 32];
            let room = if line == 0 {
                llq::BEFORE
            } else {
                cfg.per_line()
            };
            for slot in 0..room.min(count - next) {
                let d = list[next + slot];
                buf[2 * slot] = u64::from(d[0]) | u64::from(d[1]) << 32;
                buf[2 * slot + 1] = u64::from(d[2]) | u64::from(d[3]) << 32;
            }
            next += room.min(count - next);
            if line == 0 {
                // The header after the descriptors, as bytes of the line.
                let at = llq::BEFORE * llq::DESC;
                let bytes = push.header;
                for (k, chunk) in bytes.chunks(8).enumerate() {
                    let mut word = [0u8; 8];
                    word[..chunk.len()].copy_from_slice(chunk);
                    buf[at / 8 + k] = u64::from_le_bytes(word);
                }
            }
            let l = self.llq.as_ref().expect("the queue in the device");
            let slot = usize::from(self.tx_tail % DEPTH);
            let offset = l.info.offset as usize + slot * usize::from(cfg.entry);
            if !l.window.write_words(offset, &buf[..words]) {
                // A line outside the window: the lines before it stay in the queue unrung and
                // no frame is complete; the owner resets the pair.
                return false;
            }
            self.tx_tail = self.tx_tail.wrapping_add(1);
            if self.tx_tail.is_multiple_of(DEPTH) {
                self.tx_phase ^= 1;
            }
            let l = self.llq.as_mut().expect("the queue in the device");
            l.burst_left = l.burst_left.saturating_sub(1);
        }
        let l = self.llq.as_mut().expect("the queue in the device");
        if !cfg.meta_every_frame {
            l.meta = Some(meta_word);
        }
        self.tx_descs[usize::from(push.req)] = lines as u8;
        self.tx_out += lines as u16;
        true
    }

    /// `tx_submit` of one buffer for the queue in the device, with the sums asked of the device.
    /// False for a queue in the host's memory.
    pub fn tx_submit_with(&mut self, n: u16, len: u16, sum: TxSum) -> bool {
        self.llq.is_some()
            && usize::from(n) < usize::from(self.bufs.count)
            && len > 0
            && usize::from(len) <= PIECE_LEN
            && self.tx_descs[usize::from(n)] == 0
            && self.tx_submit_llq_with(&[(n, len)], sum)
    }

    fn tx_submit_llq_with(&mut self, pieces: &[(u16, u16)], sum: TxSum) -> bool {
        let Some(cfg) = self.llq.as_ref().map(|l| l.info.config) else {
            return false;
        };
        let mut header = [0u8; 256];
        let mut have = 0;
        let mut body = [(0u64, 0u16); BODY_MAX];
        let mut parts = 0;
        for &(n, len) in pieces {
            let take = usize::from(len).min(cfg.header_max() - have);
            let bytes = self.frame_bytes(n, usize::from(len));
            header[have..have + take].copy_from_slice(&bytes[..take]);
            have += take;
            if usize::from(len) > take {
                if parts == BODY_MAX {
                    return false;
                }
                body[parts] = (
                    self.bufs.frame_pa(n) + take as u64,
                    (usize::from(len) - take) as u16,
                );
                parts += 1;
            }
        }
        self.tx_push(&Push {
            header: &header[..have],
            body: &body[..parts],
            req: pieces[0].0,
            sum,
        })
    }

    /// The `len` bytes of the frame in buffer `n`, as the host wrote them.
    fn frame_bytes(&self, n: u16, len: usize) -> &[u8] {
        let at = self.bufs.va + usize::from(n) * BUFFER_LEN + HDR_LEN;
        // SAFETY: the buffer is in the object the owner promised (`new`), and `len` is what the
        // caller put in it; the device only reads it.
        unsafe { core::slice::from_raw_parts(at as *const u8, len) }
    }

    /// Whether a completion of receiving is waiting.
    pub fn rx_ready(&self) -> bool {
        let at = RX_CQ_AT + usize::from(self.rx_head % DEPTH) * RX_CDESC;
        self.p.rmb();
        u8::from(self.get32(at + RX_CDESC_STATUS) & RX_STATUS_PHASE != 0) == self.rx_head_phase
    }

    /// The next completion of receiving, if one is there: `whole` is false for
    /// a frame that took more than one descriptor, which the owner drops
    /// (every descriptor of it comes out as one `Rx`, its buffer to be given
    /// back).
    pub fn rx_pop(&mut self) -> Result<Option<Rx>, Bad> {
        let at = RX_CQ_AT + usize::from(self.rx_head % DEPTH) * RX_CDESC;
        self.p.rmb();
        let status = self.get32(at + RX_CDESC_STATUS);
        if u8::from(status & RX_STATUS_PHASE != 0) != self.rx_head_phase {
            return Ok(None);
        }
        self.p.rmb();
        let len = self.get16(at + RX_CDESC_LENGTH);
        let n = self.get16(at + RX_CDESC_REQ_ID);
        if n >= self.bufs.count || self.rx_out == 0 {
            return Err(Bad::Unknown);
        }
        self.rx_head = self.rx_head.wrapping_add(1);
        if self.rx_head.is_multiple_of(DEPTH) && !cfg!(feature = "break-cq-phase") {
            self.rx_head_phase ^= 1;
        }
        self.rx_out -= 1;
        self.rx_unreported += 1;
        if self.rx_unreported >= HEAD_EVERY && !cfg!(feature = "break-cq-head") {
            self.rx_unreported = 0;
            // The device may give no head doorbell (offset 0, which is VERSION): no write.
            if self.info.rx_cq_head_db != 0 || cfg!(feature = "break-head-zero") {
                self.p
                    .write32(self.info.rx_cq_head_db, u32::from(self.rx_head));
            }
        }
        let first = status & RX_STATUS_FIRST != 0;
        let last = status & RX_STATUS_LAST != 0;
        let whole = first && last;
        let sum_ok = status & RX_STATUS_L4_CSUM_CHECKED != 0
            && status & (RX_STATUS_L3_CSUM_ERR | RX_STATUS_L4_CSUM_ERR) == 0;
        Ok(Some(Rx {
            n,
            len,
            sum_ok,
            whole,
            first,
            last,
        }))
    }

    /// The next whole frame of receiving: the completions are taken one by one and the buffers
    /// of a frame that took several descriptors are gathered (in the order of the wire) until
    /// its last descriptor comes, so the owner gets the frame in one piece of bookkeeping. A
    /// frame whose last descriptor has not come yet stays with the pair and `Empty` is
    /// returned. `Err` when the device breaks the order of the pieces.
    pub fn rx_frame(&mut self) -> Result<Taken, Bad> {
        loop {
            let Some(p) = self.rx_pop()? else {
                return Ok(Taken::Empty);
            };
            if usize::from(p.len) > PIECE_LEN {
                return Err(Bad::Unknown);
            }
            if self.rx_discard {
                self.rx_discard = !p.last;
                return Ok(Taken::Dropped(Pieces::one(p.n, p.len)));
            }
            if p.first != (self.rx_run.count == 0) {
                return Err(Bad::Unknown);
            }
            if cfg!(feature = "break-rx-continuation") && !p.first {
                // The pieces after the first are thrown away: a frame of several buffers never
                // comes out whole.
                return Ok(Taken::Dropped(Pieces::one(p.n, p.len)));
            }
            self.rx_run.push(p.n, p.len);
            if self.rx_run.count > PIECES_MAX {
                // More pieces than the longest frame takes: they go back, and so do the pieces
                // that follow, up to the last.
                self.rx_discard = !p.last;
                return Ok(Taken::Dropped(core::mem::take(&mut self.rx_run)));
            }
            if p.last {
                let pieces = core::mem::take(&mut self.rx_run);
                return Ok(Taken::Frame {
                    pieces,
                    sum_ok: p.sum_ok,
                });
            }
        }
    }

    /// Takes up to `limit` completions of sending, each handed to `done` with
    /// the buffer it names. The number taken, or a request the pair does not
    /// hold. One register access at most (the head, after half a queue).
    pub fn tx_reclaim(&mut self, limit: usize, mut done: impl FnMut(u16)) -> Result<usize, Bad> {
        let mut taken = 0;
        while taken < limit {
            let at = TX_CQ_AT + usize::from(self.tx_head % DEPTH) * TX_CDESC;
            self.p.rmb();
            if self.get8(at + TX_CDESC_FLAGS) & TX_CDESC_PHASE != self.tx_head_phase {
                break;
            }
            self.p.rmb();
            let n = self.get16(at + TX_CDESC_REQ_ID);
            if n >= self.bufs.count || self.tx_out == 0 || self.tx_descs[usize::from(n)] == 0 {
                return Err(Bad::Unknown);
            }
            self.tx_head = self.tx_head.wrapping_add(1);
            if self.tx_head.is_multiple_of(DEPTH) {
                self.tx_head_phase ^= 1;
            }
            self.tx_out -= u16::from(self.tx_descs[usize::from(n)]);
            self.tx_descs[usize::from(n)] = 0;
            self.tx_unreported += 1;
            done(n);
            taken += 1;
        }
        if self.tx_unreported >= HEAD_EVERY && !cfg!(feature = "break-cq-head") {
            self.tx_unreported = 0;
            if self.info.tx_cq_head_db != 0 || cfg!(feature = "break-head-zero") {
                self.p
                    .write32(self.info.tx_cq_head_db, u32::from(self.tx_head));
            }
        }
        Ok(taken)
    }

    /// Whether a completion of sending is waiting.
    pub fn tx_ready(&self) -> bool {
        let at = TX_CQ_AT + usize::from(self.tx_head % DEPTH) * TX_CDESC;
        self.p.rmb();
        self.get8(at + TX_CDESC_FLAGS) & TX_CDESC_PHASE == self.tx_head_phase
    }

    /// Lets the device interrupt for the next completion of receiving: the
    /// vector is masked after each interrupt until this write.
    pub fn unmask_rx(&mut self) {
        if !cfg!(feature = "break-no-unmask") {
            self.p
                .write32(self.info.rx_unmask, INTR_UNMASK | INTR_NO_MODERATION_UPDATE);
        }
    }

    /// Whether the device has completions of receiving to give or room for the
    /// queue to be looked at once more (`rx_pop` is the check).
    pub fn rx_pending(&self) -> bool {
        self.rx_ready()
    }
}
