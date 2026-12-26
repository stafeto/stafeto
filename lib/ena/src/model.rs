// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A model of the device on the host, for the tests of the driver: the
//! register file of BAR 0, the admin queue with its phases, the answers to
//! GET_FEATURE, SET_FEATURE and GET_STATS, the event queue with keep-alive
//! once a second of the model's clock, the reset and the read of a register
//! through memory. It shares the driver's memory (`Region`) the way a device
//! does, through the physical addresses the driver wrote, and it notes each
//! thing a real device would refuse or not survive (`violations`).
//!
//! The model runs on the clock of the test (`advance`), which the driver reads
//! through `Platform::now_ns`. It checks the logic of the driver (phases,
//! wraps, order of the reset, deadlines). It cannot catch an error the driver
//! and the model make alike, nor what Nitro does (which features it insists
//! on, the time of a command): the host tests are the first line and the
//! device is the second.

extern crate std;

use crate::admin as adm;
use crate::device::{Platform, Region};
use crate::io;
use crate::regs;
use core::fmt;
use std::cell::RefCell;
use std::rc::Rc;
use std::string::{String, ToString};
use std::vec;
use std::vec::Vec;

const MS: u64 = 1_000_000;

/// What the model does that a healthy device does not.
#[derive(Clone, Debug)]
pub struct Scenario {
    /// Every admin command with this opcode answers with this status.
    pub error_status: Option<(u8, u8)>,
    /// Admin answers come this long after the doorbell.
    pub answer_delay_ns: u64,
    /// No keep-alive events.
    pub no_keep_alive: bool,
    /// The reset never finishes.
    pub reset_never_ends: bool,
    /// A read through memory is never answered.
    pub readless_dead: bool,
    /// The width of the DMA addresses the device can use.
    pub dma_width: u32,
    /// `DEV_STS.FATAL_ERROR` rises at this time.
    pub fatal_at_ns: Option<u64>,
    /// The device posts a fatal-error event at this time.
    pub fatal_event_at_ns: Option<u64>,
    /// How long a reset takes.
    pub reset_ns: u64,
    /// The device's `mmio_read_timeout` hint in ms, 0 for none.
    pub hint_mmio_ms: u16,
    /// The admin completion carries another command's id.
    pub wrong_command_id: bool,
    /// An old device posts a completion into slot 1 of the old completion queue
    /// 10 ms into the reset (id 1, success, the first phase, an empty body).
    pub stale_at_reset: bool,
    /// The device advertises the ENI statistics.
    pub eni_stats: bool,
    /// The next requests for a read through memory that go unanswered.
    pub readless_drop: u32,
    /// The device lacks extended reset reasons (always, in this model).
    /// The next reset ends the delay of the answers.
    pub delay_ends_at_reset: bool,
    /// The device posts a link-change event (up) once the groups are set.
    pub link_event: bool,
    /// The device says it needs no hint-less commands: LLQ is listed.
    pub llq: bool,
    /// The platform gives the driver a window of BAR 2 (`Platform::llq_window`), so that the
    /// driver puts the queue of sending in the device. QEMU has no LLQ: this model is the whole
    /// of the device side of it (docs/ena.md).
    pub llq_window: bool,
    /// The bytes of a burst the device lists (0 for no limit), and the sizes of an entry (the
    /// bits of `ena_admin_llq_ring_entry_size`) and the accel flags it lists.
    pub llq_burst_bytes: u16,
    pub llq_entries: u16,
    pub llq_accel: u16,
    /// The device's `missing_tx_completion_timeout` hint in ms (0 not given, 0xFFFF no check).
    pub hint_missing_tx_ms: u16,
    /// The device's `missed_tx_completion_count_threshold_to_reset` hint, 0 for none.
    pub hint_missing_tx_count: u16,
    /// The device takes the frames of the queue of sending and holds their completions (a
    /// stuck queue) until `Model::release_held` or the next reset, which cures it.
    pub lose_tx_completions: bool,
}

// Check an unfragmented IPv4 TCP segment independently of TX metadata.
fn tcp_verified(frame: &[u8]) -> bool {
    if frame.len() < 54
        || frame[12..14] != [8, 0]
        || frame[14] != 0x45
        || frame[23] != 6
        || frame[20] & 0x3f != 0
        || frame[21] != 0
    {
        return false;
    }
    let end = 14 + usize::from(u16::from_be_bytes([frame[16], frame[17]]));
    let Some(tcp) = frame.get(34..end) else {
        return false;
    };
    let header = usize::from(frame[46] >> 4) * 4;
    if !(20..=tcp.len()).contains(&header) {
        return false;
    }
    let mut sum = 6 + tcp.len() as u32;
    for pair in frame[26..end].chunks(2) {
        sum += u32::from(u16::from_be_bytes([
            pair[0],
            pair.get(1).copied().unwrap_or(0),
        ]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

impl Default for Scenario {
    fn default() -> Scenario {
        Scenario {
            error_status: None,
            answer_delay_ns: 0,
            no_keep_alive: false,
            reset_never_ends: false,
            readless_dead: false,
            dma_width: 48,
            fatal_at_ns: None,
            fatal_event_at_ns: None,
            reset_ns: 5 * MS,
            hint_mmio_ms: 0,
            wrong_command_id: false,
            delay_ends_at_reset: false,
            stale_at_reset: false,
            eni_stats: true,
            readless_drop: 0,
            link_event: true,
            llq: false,
            llq_window: false,
            llq_burst_bytes: 512,
            llq_entries: adm::LLQ_ENTRY_128 | adm::LLQ_ENTRY_256,
            llq_accel: 1 << adm::LLQ_DISABLE_META_CACHING | 1 << adm::LLQ_LIMIT_TX_BURST,
            hint_missing_tx_ms: 5_000,
            hint_missing_tx_count: 0,
            lose_tx_completions: false,
        }
    }
}

/// The registers of BAR 0 the model gives the queues (a real device tells the
/// owner where its doorbells are in the answer of CREATE_SQ and CREATE_CQ).
pub const DB_TX: u32 = 0x1000;
pub const DB_RX: u32 = 0x1004;
pub const HEAD_TX: u32 = 0x1008;
pub const HEAD_RX: u32 = 0x100c;
pub const UNMASK_RX: u32 = 0x1010;
/// Where the model's MSI-X table is in BAR 0.
pub const MSIX_TABLE: u32 = 0x2000;

#[derive(Clone, Copy, Default)]
struct Cq {
    base: u64,
    interrupt: bool,
    vector: u32,
    words: u8,
    /// Completions the device posted, and the head the driver last wrote.
    tail: u16,
    head_seen: u16,
}

#[derive(Clone, Copy, Default)]
struct Sq {
    base: u64,
    cq: u16,
    rx: bool,
    /// The descriptors the device has taken, and the tail the driver last rang.
    head: u16,
    tail: u16,
    /// The queue lies in the device (LLQ): its lines are in the window of BAR 2.
    device: bool,
}

struct Answer {
    due_ns: u64,
    entry: [u8; adm::ENTRY],
}

pub struct Inner {
    pub scenario: Scenario,
    region: Region,
    /// The regions after the first the device may address (the buffers).
    extra: Vec<Region>,
    now: u64,
    // The register file.
    aq_base: u64,
    acq_base: u64,
    aenq_base: u64,
    aq_caps: u32,
    acq_caps: u32,
    aenq_caps: u32,
    aenq_head_db: u32,
    resp_lo: u32,
    resp_hi: u32,
    dev_ctl: u32,
    intr_mask: u32,
    reset_until: Option<u64>,
    // The admin queue.
    aq_head: u16,
    aq_phase: u8,
    acq_tail: u16,
    acq_phase: u8,
    answers: Vec<Answer>,
    // The event queue.
    aenq_tail: u16,
    aenq_phase: u8,
    next_keep_ns: u64,
    enabled_groups: u32,
    keep_sent: u64,
    // What the driver set.
    pub mtu: u32,
    // What the model saw.
    pub violations: Vec<String>,
    pub log: Vec<String>,
    pub commands: Vec<u8>,
    pub resets: Vec<u32>,
    pub read_requests: u32,
    /// Plain reads of a register.
    pub reg_reads: u32,
    /// Writes to a register (the doorbells, the heads, the table).
    pub reg_writes: u32,
    pub reset_sequence: Vec<&'static str>,
    revision: u8,
    link_pending: bool,
    stale_due: Option<u64>,
    host_info: Option<[u8; 16]>,
    // The pair.
    cqs: Vec<Cq>,
    sqs: Vec<Sq>,
    /// The MSI-X table as written, four words a vector, and whether it is on.
    pub table: [[u32; 4]; 3],
    pub msix_on: bool,
    /// Function Mask of the capability, and the calls of `msix_control` in order.
    pub msix_fm: bool,
    pub msix_ctl: Vec<(bool, bool)>,
    /// The device gives no head doorbell for the completion queues (offset 0).
    pub zero_head_db: bool,
    pub window_len: u64,
    /// The MSI-X table lies in a window of its own (another BAR): its words are reached by
    /// `table_read32` and `table_write32` from offset 0, and nothing of it is in BAR 0.
    pub table_apart: bool,
    /// Words of BAR 0 the driver reached where a table apart is not.
    pub table_strays: u32,
    /// The addresses and data the driver can take from the owner: vector 0 and 1.
    pub vectors: [Option<(u64, u32)>; 2],
    /// The entries of the table the owner says it reaches (`Platform::msix_entries`).
    pub msix_entries: u16,
    /// The pending bit of each entry: a message held back by the mask of its table entry.
    pub msix_pending: [bool; 3],
    /// Each vector's mask: raised by an interrupt, lowered by the driver's write.
    vector_masked: [bool; 2],
    /// The MSI the device wrote, in order: (address, data).
    pub fired: Vec<(u64, u32)>,
    /// Frames the device took from the queue of sending.
    pub sent: Vec<Vec<u8>>,
    /// Frames the device dropped for want of a buffer of receiving.
    pub rx_dropped: u32,
    /// The states the driver reported to the owner of the pair.
    pub io_states: Vec<bool>,
    /// What `io_quiet` answers.
    pub quiet: bool,
    /// Whether received frames have their L4 sum checked and good.
    pub sum_checked: bool,
    /// The completions of sending the device holds back (`Scenario::lose_tx_completions`): the
    /// completion queue and the entry.
    held: Vec<(usize, Vec<u8>)>,
    /// BAR 2: the window the lines of a queue in the device are written to, as words (the
    /// driver writes it in 64-bit stores and never reads it), and what the driver set for
    /// LLQ: the entry size in bytes and the accel flags enabled, None until it did.
    llq_mem: Vec<u64>,
    llq_set: Option<(u16, u16)>,
    /// A paired TX may use the RX barrier only for lines already written.
    llq_visible: Vec<u64>,
    rx_barrier: bool,
    wmbs: u32,
    pub barriers: u64,
    /// The lines the doorbells of sending announced, one entry for each ring, and the lines of
    /// each announced frame (the model reads whole frames from the lines).
    pub llq_rings: Vec<u16>,
    /// The meta descriptors and the first descriptors of the frames the device read from the
    /// lines, as words (the meta first, when the frame has one): what the driver asked for.
    pub llq_descs: Vec<Vec<[u32; 4]>>,
    /// The headers the device read from the lines.
    pub llq_headers: Vec<Vec<u8>>,
    /// The meta descriptor the device holds for the queue of sending (its `word2`), stored by a
    /// meta descriptor with the store flag and gone when the queue is made again.
    pub llq_meta: Option<u32>,
    /// The frames of sending whose segment the device summed (`l4_csum_enable`).
    pub llq_summed: usize,
    /// The frames of the queue in the device as they go on the wire: those that asked for a sum
    /// have it written by the device (`sent` keeps what the driver gave, the seed included).
    pub llq_wire: Vec<Vec<u8>>,
}

/// The offset of the lines in the window the model gives (`llq_descriptors_offset`), and its
/// size in bytes.
pub const LLQ_OFFSET: u32 = 0x4000;
pub const LLQ_BYTES: usize = 0x4000 + 256 * 256;

/// The model, shared by the test and the platform the driver holds.
#[derive(Clone)]
pub struct Model(pub Rc<RefCell<Inner>>);

impl Model {
    /// A model whose driver's memory is `region`.
    pub fn new(region: Region, revision: u8, scenario: Scenario) -> Model {
        Model(Rc::new(RefCell::new(Inner {
            scenario,
            region,
            extra: Vec::new(),
            now: 1_000 * MS,
            aq_base: 0,
            acq_base: 0,
            aenq_base: 0,
            aq_caps: 0,
            acq_caps: 0,
            aenq_caps: 0,
            aenq_head_db: 0,
            resp_lo: 0,
            resp_hi: 0,
            dev_ctl: 0,
            intr_mask: 0,
            reset_until: None,
            aq_head: 0,
            aq_phase: 1,
            acq_tail: 0,
            acq_phase: 1,
            answers: Vec::new(),
            aenq_tail: 0,
            aenq_phase: 1,
            next_keep_ns: 0,
            enabled_groups: 0,
            keep_sent: 0,
            mtu: 0,
            violations: Vec::new(),
            log: Vec::new(),
            commands: Vec::new(),
            resets: Vec::new(),
            read_requests: 0,
            reg_reads: 0,
            reg_writes: 0,
            reset_sequence: Vec::new(),
            revision,
            link_pending: false,
            stale_due: None,
            host_info: None,
            cqs: Vec::new(),
            sqs: Vec::new(),
            table: [[0; 4]; 3],
            msix_entries: 3,
            msix_pending: [false; 3],
            msix_on: false,
            msix_fm: false,
            msix_ctl: Vec::new(),
            zero_head_db: false,
            window_len: u64::MAX,
            table_apart: false,
            table_strays: 0,
            vectors: [None; 2],
            vector_masked: [false, true],
            fired: Vec::new(),
            sent: Vec::new(),
            rx_dropped: 0,
            io_states: Vec::new(),
            quiet: true,
            sum_checked: false,
            held: Vec::new(),
            llq_mem: vec![0; LLQ_BYTES / 8],
            llq_set: None,
            wmbs: 0,
            llq_visible: vec![0; LLQ_BYTES / 8],
            rx_barrier: false,
            barriers: 0,
            llq_rings: Vec::new(),
            llq_descs: Vec::new(),
            llq_headers: Vec::new(),
            llq_meta: None,
            llq_summed: 0,
            llq_wire: Vec::new(),
        })))
    }

    /// A region besides the driver's, which the device may address (the buffers).
    pub fn add_region(&self, r: Region) {
        self.0.borrow_mut().extra.push(r);
    }

    /// The entries of the MSI-X table: what `Platform::msix_entries` answers.
    pub fn set_msix_entries(&self, n: u16) {
        self.0.borrow_mut().msix_entries = n;
    }

    /// The pending bit of entry `v` of the table.
    pub fn msix_pending(&self, v: usize) -> bool {
        self.0.borrow().msix_pending[v]
    }

    /// The vector each queue of completions names, receiving first.
    pub fn cq_vectors(&self) -> Vec<(bool, u32)> {
        let m = self.0.borrow();
        let mut v: Vec<_> = m.cqs.iter().map(|c| (c.words == 4, c.vector)).collect();
        v.sort_by_key(|c| !c.0);
        v
    }

    /// The owner's vectors: what `Platform::msi` answers.
    pub fn set_vectors(&self, v: [Option<(u64, u32)>; 2]) {
        self.0.borrow_mut().vectors = v;
    }

    /// A frame arrives from the wire: the device puts it in the next buffer of
    /// receiving, or drops it. True when it was taken.
    pub fn inject(&self, frame: &[u8]) -> bool {
        let mut m = self.0.borrow_mut();
        let taken = m.receive(frame);
        m.tick();
        taken
    }

    /// Set the receive completion's L4 check from this frame alone.
    pub fn inject_tcp(&self, frame: &[u8]) -> bool {
        let mut m = self.0.borrow_mut();
        let old = core::mem::replace(&mut m.sum_checked, tcp_verified(frame));
        let taken = m.receive(frame);
        m.sum_checked = old;
        m.tick();
        taken
    }

    pub fn sent_frames(&self) -> Vec<Vec<u8>> {
        self.0.borrow().sent.clone()
    }

    pub fn fired(&self) -> Vec<(u64, u32)> {
        self.0.borrow().fired.clone()
    }

    pub fn table(&self) -> [[u32; 4]; 3] {
        self.0.borrow().table
    }

    pub fn msix_ctl(&self) -> Vec<(bool, bool)> {
        self.0.borrow().msix_ctl.clone()
    }

    /// The window of BAR 0 the platform of the model says it has.
    pub fn set_table_apart(&self) {
        self.0.borrow_mut().table_apart = true;
    }

    pub fn table_strays(&self) -> u32 {
        self.0.borrow().table_strays
    }

    pub fn set_window_len(&self, len: u64) {
        self.0.borrow_mut().window_len = len;
    }

    pub fn set_zero_head_db(&self, on: bool) {
        self.0.borrow_mut().zero_head_db = on;
    }

    pub fn msix_on(&self) -> bool {
        self.0.borrow().msix_on
    }

    /// Whether the owner of the pair has left the rings (`Platform::io_quiet`); true at the start.
    pub fn set_quiet(&self, quiet: bool) {
        self.0.borrow_mut().quiet = quiet;
    }

    pub fn io_states(&self) -> Vec<bool> {
        self.0.borrow().io_states.clone()
    }

    pub fn rx_dropped(&self) -> u32 {
        self.0.borrow().rx_dropped
    }

    /// The device posts the completions it held back: they come late.
    pub fn release_held(&self) {
        let mut m = self.0.borrow_mut();
        let held = core::mem::take(&mut m.held);
        for (cq, entry) in held {
            m.post(cq, entry, |e, p| {
                e[io::TX_CDESC_FLAGS] = u8::from(p);
            });
        }
    }

    /// Post just the oldest completion to expose intermediate ring ownership.
    pub fn release_oldest(&self) {
        let mut m = self.0.borrow_mut();
        let (cq, entry) = m.held.remove(0);
        m.post(cq, entry, |e, p| {
            e[io::TX_CDESC_FLAGS] = u8::from(p);
        });
    }

    /// The completions the device holds back.
    pub fn held(&self) -> usize {
        self.0.borrow().held.len()
    }

    pub fn set_sum_checked(&self, on: bool) {
        self.0.borrow_mut().sum_checked = on;
    }

    /// The platform for the driver: the same model.
    pub fn platform(&self) -> Model {
        self.clone()
    }

    pub fn now(&self) -> u64 {
        self.0.borrow().now
    }

    /// Moves the clock by `ns`, in steps of a millisecond so that the events
    /// and answers come in their order.
    pub fn advance(&self, ns: u64) {
        let mut left = ns;
        while left > 0 {
            let step = left.min(MS);
            {
                let mut m = self.0.borrow_mut();
                m.now += step;
                m.tick();
            }
            left -= step;
        }
    }

    pub fn violations(&self) -> Vec<String> {
        self.0.borrow().violations.clone()
    }

    pub fn log_lines(&self) -> Vec<String> {
        self.0.borrow().log.clone()
    }

    pub fn commands(&self) -> Vec<u8> {
        self.0.borrow().commands.clone()
    }

    pub fn resets(&self) -> Vec<u32> {
        self.0.borrow().resets.clone()
    }

    pub fn set<R>(&self, f: impl FnOnce(&mut Scenario) -> R) -> R {
        f(&mut self.0.borrow_mut().scenario)
    }

    pub fn keep_alives_sent(&self) -> u64 {
        self.0.borrow().keep_sent
    }

    pub fn intr_mask(&self) -> u32 {
        self.0.borrow().intr_mask
    }

    pub fn host_info(&self) -> Option<[u8; 16]> {
        self.0.borrow().host_info
    }

    pub fn mtu(&self) -> u32 {
        self.0.borrow().mtu
    }
}

impl Platform for Model {
    fn window_len(&self) -> u64 {
        self.0.borrow().window_len
    }

    fn table_read32(&self, offset: u32) -> u32 {
        let mut m = self.0.borrow_mut();
        m.tick();
        let at = if m.table_apart { MSIX_TABLE } else { 0 };
        m.read_reg(at + offset)
    }

    fn table_write32(&self, offset: u32, value: u32) {
        let mut m = self.0.borrow_mut();
        m.tick();
        let at = if m.table_apart { MSIX_TABLE } else { 0 };
        m.write_reg(at + offset, value);
    }

    fn read32(&self, offset: u32) -> u32 {
        let mut m = self.0.borrow_mut();
        m.tick();
        m.reg_reads += 1;
        m.read_reg(offset)
    }

    fn write32(&self, offset: u32, value: u32) {
        let mut m = self.0.borrow_mut();
        m.tick();
        m.reg_writes += 1;
        if m.table_apart && (MSIX_TABLE..MSIX_TABLE + 48).contains(&offset) {
            m.table_strays += 1;
        }
        m.write_reg(offset, value);
    }

    fn now_ns(&self) -> u64 {
        self.0.borrow().now
    }

    fn log(&self, line: fmt::Arguments<'_>) {
        self.0.borrow_mut().log.push(line.to_string());
    }

    fn msi(&self, vector: u16) -> Option<(u64, u32)> {
        self.0
            .borrow()
            .vectors
            .get(usize::from(vector))
            .copied()
            .flatten()
    }

    fn msix_entries(&self) -> u16 {
        self.0.borrow().msix_entries
    }

    fn msix_control(&self, enable: bool, function_mask: bool) {
        let mut m = self.0.borrow_mut();
        m.msix_on = enable;
        m.msix_fm = function_mask;
        m.msix_ctl.push((enable, function_mask));
    }

    fn io_state(&self, up: Option<&io::Info>) {
        self.0.borrow_mut().io_states.push(up.is_some());
    }

    fn wmb(&self) {
        let mut inner = self.0.borrow_mut();
        inner.wmbs += 1;
        inner.barriers += 1;
        if inner.llq_set.is_some() {
            let Inner {
                llq_visible,
                llq_mem,
                ..
            } = &mut *inner;
            llq_visible.copy_from_slice(llq_mem);
        }
    }

    fn llq_window(&self) -> Option<crate::llq::Window> {
        let mut m = self.0.borrow_mut();
        if !m.scenario.llq_window {
            return None;
        }
        // SAFETY: the memory is the model's vector, which does not move or shrink while the
        // model lives; the driver writes it and the model reads it, in one thread.
        Some(unsafe { crate::llq::Window::new(m.llq_mem.as_mut_ptr() as usize, LLQ_BYTES) })
    }

    fn io_quiet(&self) -> bool {
        self.0.borrow().quiet
    }
}

impl Inner {
    fn va(&self, pa: u64) -> usize {
        for r in core::iter::once(&self.region).chain(&self.extra) {
            if pa >= r.pa && pa < r.pa + r.len as u64 {
                return r.va + (pa - r.pa) as usize;
            }
        }
        self.violations_push("DMA outside the driver's regions");
        self.region.va
    }

    fn violations_push(&self, what: &str) {
        // `violations` is behind `&self` in the helpers that only look: use a
        // raw cell through the pointer; the model is single-threaded.
        let this = self as *const Inner as *mut Inner;
        // SAFETY: the model is used from one thread and no reference into
        // `violations` is alive across this call.
        unsafe { (*this).violations.push(what.to_string()) }
    }

    fn mem_get(&self, va: usize, len: usize) -> Vec<u8> {
        (0..len)
            // SAFETY: `va` lies in the driver's region, which stays valid (the
            // promise of `Ena::open`).
            .map(|i| unsafe { core::ptr::read_volatile((va + i) as *const u8) })
            .collect()
    }

    fn mem_put(&self, va: usize, bytes: &[u8]) {
        for (i, b) in bytes.iter().enumerate() {
            // SAFETY: as for `mem_get`.
            unsafe { core::ptr::write_volatile((va + i) as *mut u8, *b) }
        }
    }

    fn check_pa(&self, pa: u64, what: &str) {
        let width = self.scenario.dma_width;
        if width < 64 && (pa + 63) >> width != 0 {
            self.violations_push(&std::format!("{what} above the DMA width of {width} bits"));
        }
    }

    fn in_reset(&self) -> bool {
        self.reset_until.is_some()
    }

    fn status(&self) -> u32 {
        let mut sts = regs::DEV_STS_READY_MASK;
        if self.in_reset() {
            sts |= regs::DEV_STS_RESET_IN_PROGRESS_MASK;
        }
        if self.scenario.fatal_at_ns.is_some_and(|t| self.now >= t) {
            sts |= regs::DEV_STS_FATAL_ERROR_MASK;
        }
        sts
    }

    fn read_reg(&mut self, offset: u32) -> u32 {
        match offset {
            regs::VERSION => 0x0000_0201,
            regs::CONTROLLER_VERSION => 0x0100_0001,
            regs::CAPS => {
                // Reset timeout 3 (300 ms), DMA width, admin command timeout 3 (300 ms).
                3 << regs::CAPS_RESET_TIMEOUT_SHIFT & regs::CAPS_RESET_TIMEOUT_MASK
                    | self.scenario.dma_width << regs::CAPS_DMA_ADDR_WIDTH_SHIFT
                    | 3 << regs::CAPS_ADMIN_CMD_TO_SHIFT
            }
            regs::DEV_STS => self.status(),
            regs::DEV_CTL => self.dev_ctl,
            o if (MSIX_TABLE..MSIX_TABLE + 48).contains(&o) => {
                let i = (o - MSIX_TABLE) as usize;
                self.table[i / 16][(i % 16) / 4]
            }
            _ => 0,
        }
    }

    fn write_reg(&mut self, offset: u32, value: u32) {
        let configuring = matches!(
            offset,
            regs::AQ_BASE_LO
                | regs::AQ_BASE_HI
                | regs::AQ_CAPS
                | regs::ACQ_BASE_LO
                | regs::ACQ_BASE_HI
                | regs::ACQ_CAPS
                | regs::AENQ_BASE_LO
                | regs::AENQ_BASE_HI
                | regs::AENQ_CAPS
                | regs::AENQ_HEAD_DB
                | regs::AQ_DB
        );
        if configuring && self.in_reset() {
            self.violations_push("a queue register written while the reset is in progress");
        }
        match offset {
            regs::DEV_CTL => {
                let was = self.dev_ctl;
                self.dev_ctl = value;
                if value & regs::DEV_CTL_DEV_RESET_MASK != 0 {
                    let reason = (value & regs::DEV_CTL_RESET_REASON_MASK)
                        >> regs::DEV_CTL_RESET_REASON_SHIFT
                        | (value & regs::DEV_CTL_RESET_REASON_EXT_MASK)
                            >> regs::DEV_CTL_RESET_REASON_EXT_SHIFT
                            << 4;
                    self.resets.push(reason);
                    self.reset_sequence.push("asserted");
                    self.start_reset();
                } else if was & regs::DEV_CTL_DEV_RESET_MASK != 0 {
                    self.reset_sequence.push("released");
                }
            }
            regs::AQ_BASE_LO => self.aq_base = self.aq_base & !0xFFFF_FFFF | u64::from(value),
            regs::AQ_BASE_HI => self.aq_base = self.aq_base & 0xFFFF_FFFF | u64::from(value) << 32,
            regs::ACQ_BASE_LO => self.acq_base = self.acq_base & !0xFFFF_FFFF | u64::from(value),
            regs::ACQ_BASE_HI => {
                self.acq_base = self.acq_base & 0xFFFF_FFFF | u64::from(value) << 32
            }
            regs::AENQ_BASE_LO => self.aenq_base = self.aenq_base & !0xFFFF_FFFF | u64::from(value),
            regs::AENQ_BASE_HI => {
                self.aenq_base = self.aenq_base & 0xFFFF_FFFF | u64::from(value) << 32
            }
            regs::AQ_CAPS => self.aq_caps = value,
            regs::ACQ_CAPS => self.acq_caps = value,
            regs::AENQ_CAPS => self.aenq_caps = value,
            regs::AENQ_HEAD_DB => self.aenq_head_db = value,
            regs::INTR_MASK => self.intr_mask = value,
            regs::MMIO_RESP_LO => self.resp_lo = value,
            regs::MMIO_RESP_HI => self.resp_hi = value,
            regs::MMIO_REG_READ => self.readless(value),
            regs::AQ_DB => self.doorbell(value as u16),
            regs::VERSION => self.violations_push("a write to the VERSION register"),
            DB_TX => self.sq_bell(false, value as u16),
            DB_RX => self.sq_bell(true, value as u16),
            HEAD_TX => self.cq_head(false, value as u16),
            HEAD_RX => self.cq_head(true, value as u16),
            UNMASK_RX => {
                if value & io::INTR_UNMASK != 0 {
                    self.vector_masked[1] = false;
                }
            }
            o if (MSIX_TABLE..MSIX_TABLE + 48).contains(&o) => {
                let i = (o - MSIX_TABLE) as usize;
                let (v, w) = (i / 16, (i % 16) / 4);
                if w < 3 && self.msix_on && !self.msix_fm && self.table[v][3] & 1 == 0 {
                    self.violations_push(
                        "an entry rewritten while enabled, unmasked and the function unmasked",
                    );
                }
                self.table[v][w] = value;
                // A pending message goes once its entry is unmasked.
                if w == 3 && value & 1 == 0 && self.msix_pending[v] {
                    self.msix_pending[v] = false;
                    self.raise(v);
                }
            }
            _ => {}
        }
    }

    pub fn aenq_head_db_for_test(&self) -> u32 {
        self.aenq_head_db
    }

    /// The device starts its reset. What it still has in flight (answers) stays
    /// pending and lands in the old rings while the reset runs, as a device that
    /// has not noticed the reset yet would post it; the queues are forgotten when
    /// the reset ends (`finish_reset`).
    fn start_reset(&mut self) {
        if self.scenario.delay_ends_at_reset {
            self.scenario.answer_delay_ns = 0;
        }
        self.reset_until = Some(self.now + self.scenario.reset_ns);
        self.stale_due = self.scenario.stale_at_reset.then_some(self.now + 10 * MS);
        self.resp_lo = 0;
        self.resp_hi = 0;
        self.link_pending = false;
        // A reset cures a stuck queue: what it held is gone.
        self.scenario.lose_tx_completions = false;
        self.held.clear();
    }

    fn finish_reset(&mut self) {
        self.reset_until = None;
        self.aq_base = 0;
        self.acq_base = 0;
        self.aenq_base = 0;
        self.aq_head = 0;
        self.aq_phase = 1;
        self.acq_tail = 0;
        self.acq_phase = 1;
        self.aenq_tail = 0;
        self.aenq_phase = 1;
        self.aenq_head_db = 0;
        self.enabled_groups = 0;
        self.answers.clear();
        self.cqs.clear();
        self.sqs.clear();
        self.vector_masked = [false, true];
    }

    fn readless(&mut self, value: u32) {
        self.read_requests += 1;
        if self.scenario.readless_dead {
            return;
        }
        if self.scenario.readless_drop > 0 {
            self.scenario.readless_drop -= 1;
            return;
        }
        let offset =
            (value & regs::MMIO_REG_READ_REG_OFF_MASK) >> regs::MMIO_REG_READ_REG_OFF_SHIFT;
        let id = value & regs::MMIO_REG_READ_REQ_ID_MASK;
        let pa = u64::from(self.resp_hi) << 32 | u64::from(self.resp_lo);
        if pa == 0 {
            self.violations_push("a read through memory before the answer address was set");
            return;
        }
        let v = self.read_reg(offset);
        let mut resp = [0u8; adm::READLESS_LEN];
        resp[adm::READLESS_REQ_ID..][..2].copy_from_slice(&(id as u16).to_le_bytes());
        resp[adm::READLESS_REG_OFF..][..2].copy_from_slice(&(offset as u16).to_le_bytes());
        resp[adm::READLESS_REG_VAL..][..4].copy_from_slice(&v.to_le_bytes());
        let va = self.va(pa);
        self.mem_put(va, &resp);
    }

    fn doorbell(&mut self, tail: u16) {
        if self.aq_base == 0 {
            self.violations_push("the admin doorbell rang without a queue");
            return;
        }
        self.check_pa(self.aq_base, "the admin queue");
        self.check_pa(self.acq_base, "the admin completion queue");
        while self.aq_head != tail {
            let slot = usize::from(self.aq_head & (adm::ADMIN_DEPTH - 1));
            let va = self.va(self.aq_base) + slot * adm::ENTRY;
            let entry = self.mem_get(va, adm::ENTRY);
            if entry[adm::AQ_FLAGS] & adm::AQ_FLAG_PHASE != self.aq_phase {
                self.violations_push("an admin command with the wrong phase");
                return;
            }
            self.aq_head = self.aq_head.wrapping_add(1);
            if self.aq_head & (adm::ADMIN_DEPTH - 1) == 0 {
                self.aq_phase ^= 1;
            }
            let entry: [u8; adm::ENTRY] = entry.try_into().unwrap();
            let answer = self.execute(&entry);
            self.answers.push(Answer {
                due_ns: self.now + self.scenario.answer_delay_ns,
                entry: answer,
            });
        }
        self.deliver();
    }

    fn execute(&mut self, cmd: &[u8; adm::ENTRY]) -> [u8; adm::ENTRY] {
        let opcode = cmd[adm::AQ_OPCODE];
        self.commands.push(opcode);
        let id = u16::from_le_bytes([cmd[0], cmd[1]]) & adm::AQ_COMMAND_ID_MASK;
        let mut out = [0u8; adm::ENTRY];
        let shown = if self.scenario.wrong_command_id {
            id ^ 0x55
        } else {
            id
        };
        out[adm::ACQ_COMMAND..][..2].copy_from_slice(&shown.to_le_bytes());
        let mut status = adm::SUCCESS;
        if let Some((op, st)) = self.scenario.error_status
            && op == opcode
        {
            status = st;
        } else {
            match opcode {
                adm::GET_FEATURE => {
                    if cmd[adm::FEAT_ID] == adm::MAX_QUEUES_EXT && cmd[adm::FEAT_VERSION] != 1 {
                        self.violations_push("the extended queue limits asked in version 0");
                    }
                    status = self.get_feature(cmd[adm::FEAT_ID], &mut out)
                }
                adm::SET_FEATURE => status = self.set_feature(cmd),
                adm::CREATE_CQ => status = self.create_cq(cmd, &mut out),
                adm::CREATE_SQ => status = self.create_sq(cmd, &mut out),
                adm::GET_STATS => {
                    if cmd[adm::STATS_TYPE] == adm::STATS_TYPE_ENI {
                        for (i, n) in [11u64, 22, 33, 44, 55].iter().enumerate() {
                            out[adm::ACQ_DATA + 8 * i..][..8].copy_from_slice(&n.to_le_bytes());
                        }
                    }
                }
                _ => status = adm::UNSUPPORTED_OPCODE,
            }
        }
        out[adm::ACQ_STATUS] = status;
        out
    }

    fn addr_at(cmd: &[u8; adm::ENTRY], at: usize) -> u64 {
        u64::from(u32::from_le_bytes(cmd[at..at + 4].try_into().unwrap()))
            | u64::from(u16::from_le_bytes([cmd[at + 4], cmd[at + 5]])) << 32
    }

    fn create_cq(&mut self, cmd: &[u8; adm::ENTRY], out: &mut [u8; adm::ENTRY]) -> u8 {
        let depth = u16::from_le_bytes([cmd[adm::CQ_DEPTH], cmd[adm::CQ_DEPTH + 1]]);
        let base = Self::addr_at(cmd, adm::CQ_BA);
        let words = cmd[adm::CQ_CAPS_2] & 0x1F;
        if depth != io::DEPTH || !(words == 2 || words == 4) || self.cqs.len() >= 2 {
            self.violations_push("a completion queue asked for with a wrong depth or entry size");
            return adm::ILLEGAL_PARAMETER;
        }
        // A device with vectors makes no queue before MSI-X is on and its function mask is
        // clear (the order of the BSD driver, which a device may hold a driver to), and none
        // without interrupt mode (seen on a c6gn).
        let interrupt = cmd[adm::CQ_CAPS_1] & adm::CQ_INTERRUPT_MODE != 0;
        if self.vectors[1].is_some() && (!self.msix_on || self.msix_fm || !interrupt) {
            return adm::UNKNOWN_ERROR;
        }
        self.check_pa(base, "a completion queue");
        let vector = u32::from_le_bytes(
            cmd[adm::CQ_MSIX_VECTOR..adm::CQ_MSIX_VECTOR + 4]
                .try_into()
                .unwrap(),
        );
        let idx = self.cqs.len() as u16;
        self.cqs.push(Cq {
            base,
            interrupt,
            vector,
            words,
            ..Cq::default()
        });
        let body = &mut out[adm::ACQ_DATA..];
        body[adm::CQ_RESP_IDX..][..2].copy_from_slice(&idx.to_le_bytes());
        body[2..4].copy_from_slice(&depth.to_le_bytes());
        let (head, unmask) = if words == 4 {
            (HEAD_RX, UNMASK_RX)
        } else {
            (HEAD_TX, 0)
        };
        let head = if self.zero_head_db { 0 } else { head };
        body[adm::CQ_RESP_HEAD_DB..][..4].copy_from_slice(&head.to_le_bytes());
        body[adm::CQ_RESP_UNMASK..][..4].copy_from_slice(&unmask.to_le_bytes());
        adm::SUCCESS
    }

    fn create_sq(&mut self, cmd: &[u8; adm::ENTRY], out: &mut [u8; adm::ENTRY]) -> u8 {
        let direction = cmd[adm::SQ_IDENTITY] >> adm::SQ_DIRECTION_SHIFT;
        let cq = u16::from_le_bytes([cmd[adm::SQ_CQ_IDX], cmd[adm::SQ_CQ_IDX + 1]]);
        let depth = u16::from_le_bytes([cmd[adm::SQ_DEPTH], cmd[adm::SQ_DEPTH + 1]]);
        let base = Self::addr_at(cmd, adm::SQ_BA);
        let rx = direction == adm::SQ_DIRECTION_RX;
        let placement = cmd[adm::SQ_CAPS_2] & 0xF;
        let device = placement == adm::PLACEMENT_DEVICE;
        if device && (rx || self.llq_set.is_none()) {
            self.violations_push("a queue in the device without LLQ set, or for receiving");
            return adm::ILLEGAL_PARAMETER;
        }
        if device {
            self.llq_meta = None;
        }
        let cq_ok = self
            .cqs
            .get(usize::from(cq))
            .is_some_and(|c| (c.words == 4) == rx);
        if depth != io::DEPTH
            || !(direction == adm::SQ_DIRECTION_TX || rx)
            || !cq_ok
            || !(placement == adm::PLACEMENT_HOST || device)
            || cmd[adm::SQ_CAPS_3] & 1 != 1
            || self.sqs.len() >= 2
        {
            self.violations_push("a submission queue asked for with a wrong field");
            return adm::ILLEGAL_PARAMETER;
        }
        if !device {
            self.check_pa(base, "a submission queue");
        }
        let idx = self.sqs.len() as u16;
        self.sqs.push(Sq {
            base,
            cq,
            rx,
            device,
            ..Sq::default()
        });
        let body = &mut out[adm::ACQ_DATA..];
        body[adm::SQ_RESP_IDX..][..2].copy_from_slice(&idx.to_le_bytes());
        let db = if rx { DB_RX } else { DB_TX };
        body[adm::SQ_RESP_DB..][..4].copy_from_slice(&db.to_le_bytes());
        if device {
            body[adm::SQ_RESP_LLQ_DESCS..][..4].copy_from_slice(&LLQ_OFFSET.to_le_bytes());
        }
        adm::SUCCESS
    }

    fn sq_of(&self, rx: bool) -> Option<usize> {
        self.sqs.iter().position(|q| q.rx == rx)
    }

    /// A completion into queue `cq`: the entry `bytes` (the phase is the
    /// model's), and the interrupt it may raise.
    fn post(&mut self, cq: usize, mut entry: Vec<u8>, phase_at: fn(&mut [u8], bool)) {
        let c = self.cqs[cq];
        let slot = usize::from(c.tail % io::DEPTH);
        let size = usize::from(c.words) * 4;
        let phase = (c.tail / io::DEPTH).is_multiple_of(2);
        // The first pass is phase 1, and it turns at each wrap.
        phase_at(&mut entry, phase);
        if !self.zero_head_db && c.tail.wrapping_sub(c.head_seen) >= io::DEPTH {
            self.violations_push("a completion queue overrun: the head was not told");
        }
        let va = self.va(c.base) + slot * size;
        self.mem_put(va, &entry);
        self.cqs[cq].tail = c.tail.wrapping_add(1);
        if c.interrupt {
            self.raise(c.vector as usize);
        }
    }

    /// The device writes the MSI of `vector` once, until it is unmasked.
    fn raise(&mut self, vector: usize) {
        if vector >= 3 || !self.msix_on || self.msix_fm {
            return;
        }
        let t = self.table[vector];
        // Raised only with MSI-X on, the entry unmasked, the admin vector's own
        // mask (`INTR_MASK`) clear, and the pair's vector unmasked after its last.
        // A masked entry sends nothing and sets its pending bit (PCI Local Bus 3.0, 6.8.2).
        if t[3] & 1 != 0 {
            self.msix_pending[vector] = true;
            return;
        }
        if vector < 2 && self.vector_masked[vector] || vector == 0 && self.intr_mask != 0 {
            return;
        }
        if vector == 1 {
            self.vector_masked[1] = true;
        }
        self.fired
            .push((u64::from(t[0]) | u64::from(t[1]) << 32, t[2]));
    }

    fn cq_head(&mut self, rx: bool, head: u16) {
        if let Some(c) = self.cqs.iter_mut().find(|c| (c.words == 4) == rx) {
            c.head_seen = head;
        }
    }

    fn sq_bell(&mut self, rx: bool, tail: u16) {
        let Some(i) = self.sq_of(rx) else {
            self.violations_push("a doorbell rang without a queue");
            return;
        };
        self.sqs[i].tail = tail;
        if rx {
            self.rx_barrier = self.wmbs != 0;
            self.wmbs = 0;
            return;
        }
        if self.sqs[i].device {
            self.llq_bell(i);
            return;
        }
        while self.sqs[i].head != self.sqs[i].tail {
            let q = self.sqs[i];
            // The descriptors of one frame: the first with the first flag and the request of the
            // completion, the others with neither, the last with the last flag.
            let mut frame = Vec::new();
            let mut req = 0usize;
            let mut at = q.head;
            let mut first = true;
            loop {
                if at == q.tail {
                    self.violations_push("a frame of sending without its last descriptor");
                    return;
                }
                let slot = usize::from(at % io::DEPTH);
                let va = self.va(q.base) + slot * io::TX_DESC;
                let d = self.mem_get(va, io::TX_DESC);
                let word = |k: usize| u32::from_le_bytes(d[k..k + 4].try_into().unwrap());
                let phase = u32::from((at / io::DEPTH).is_multiple_of(2));
                if word(0) >> io::TX_PHASE_SHIFT & 1 != phase {
                    self.violations_push("a descriptor of sending with the wrong phase");
                    return;
                }
                let flags = word(0);
                if (flags & io::TX_FIRST != 0) != first || (flags & io::TX_COMP_REQ != 0) != first {
                    self.violations_push(
                        "a descriptor of sending with the first flag or the completion request in the wrong place",
                    );
                }
                let len = (flags & io::TX_LEN_MASK) as usize;
                if first {
                    req = ((word(4) & io::TX_REQ_ID_LO_MASK) >> io::TX_REQ_ID_LO_SHIFT
                        | (flags & io::TX_REQ_ID_HI_MASK) >> io::TX_REQ_ID_HI_SHIFT << 10)
                        as usize;
                }
                let pa = u64::from(word(8)) | u64::from(word(12) & io::TX_ADDR_HI_MASK) << 32;
                self.check_pa(pa, "a buffer of sending");
                frame.extend_from_slice(&self.mem_get(self.va(pa), len));
                at = at.wrapping_add(1);
                first = false;
                if flags & io::TX_LAST != 0 {
                    break;
                }
            }
            if self.mtu != 0 && frame.len() > self.mtu as usize + 14 {
                self.violations_push("a frame of sending longer than the MTU");
            }
            self.sent.push(frame);
            self.sqs[i].head = at;
            let mut c = vec_of(io::TX_CDESC);
            c[io::TX_CDESC_REQ_ID..][..2].copy_from_slice(&(req as u16).to_le_bytes());
            if self.scenario.lose_tx_completions {
                self.held.push((usize::from(q.cq), c));
                continue;
            }
            self.post(usize::from(q.cq), c, |e, p| {
                e[io::TX_CDESC_FLAGS] = u8::from(p);
            });
        }
    }

    /// The doorbell of a queue in the device: the lines from the head to the tail are read from
    /// the window, frame by frame, as the device does. Checks what the reference driver does and
    /// the specification asks: the barrier before the doorbell, at most one burst of lines
    /// between two doorbells, the phase of every descriptor, the first, last and completion
    /// flags in their places, the header no longer than the first line holds.
    fn llq_bell(&mut self, i: usize) {
        let q = self.sqs[i];
        let (entry, flags) = self.llq_set.expect("a queue in the device");
        let entry = usize::from(entry);
        let new = q.tail.wrapping_sub(q.head);
        if self.wmbs == 0 && !self.rx_barrier && new != 0 {
            self.violations_push("a doorbell for new lines of sending with no barrier before it");
        }
        if new != 0 && self.llq_visible != self.llq_mem {
            self.violations_push("LLQ store after the last write barrier");
        }
        self.rx_barrier = false;
        self.wmbs = 0;
        self.llq_rings.push(new);
        let burst = self.scenario.llq_burst_bytes / entry as u16;
        if flags & 1 << adm::LLQ_LIMIT_TX_BURST != 0 && burst > 0 && new > burst {
            self.violations_push("a doorbell for more lines than a burst the device allows");
        }
        let mut at = q.head;
        let line_words = entry / 8;
        let word = |m: &Inner, line: u16, k: usize| -> u64 {
            let slot = usize::from(line % io::DEPTH);
            m.llq_mem[(LLQ_OFFSET as usize + slot * entry) / 8 + k]
        };
        let desc = |m: &Inner, line: u16, slot: usize| -> [u32; 4] {
            let (a, b) = (word(m, line, 2 * slot), word(m, line, 2 * slot + 1));
            [a as u32, (a >> 32) as u32, b as u32, (b >> 32) as u32]
        };
        let phase_of = |line: u16| u32::from((line / io::DEPTH).is_multiple_of(2));
        while at != q.tail {
            let first_line = at;
            let mut descs: Vec<[u32; 4]> = Vec::new();
            let mut header = Vec::new();
            let mut frame_descs = 0usize;
            let mut meta = false;
            let mut hdr_len = 0usize;
            let mut req = 0usize;
            let mut body: Vec<(u64, usize)> = Vec::new();
            let mut closed = false;
            let mut line = at;
            let mut slot = 0;
            while !closed {
                if line == q.tail {
                    self.violations_push("a frame in the lines without its last descriptor");
                    return;
                }
                let room = if line == first_line {
                    crate::llq::BEFORE
                } else {
                    entry / crate::llq::DESC
                };
                while slot < room {
                    let d = desc(self, line, slot);
                    slot += 1;
                    if d[0] >> io::TX_PHASE_SHIFT & 1 != phase_of(line) {
                        self.violations_push("a descriptor in the lines with the wrong phase");
                        return;
                    }
                    descs.push(d);
                    let n = descs.len() - 1;
                    if d[0] & io::TX_META_DESC != 0 {
                        if n != 0 {
                            self.violations_push("a meta descriptor that is not the first");
                            return;
                        }
                        meta = true;
                        continue;
                    }
                    frame_descs += 1;
                    let first = frame_descs == 1;
                    if (d[0] & io::TX_COMP_REQ != 0) != first {
                        self.violations_push("the completion request in the wrong descriptor");
                    }
                    if first {
                        hdr_len = (d[3] >> io::TX_HEADER_LENGTH_SHIFT) as usize;
                        req = ((d[1] & io::TX_REQ_ID_LO_MASK) >> io::TX_REQ_ID_LO_SHIFT
                            | (d[0] & io::TX_REQ_ID_HI_MASK) >> io::TX_REQ_ID_HI_SHIFT << 10)
                            as usize;
                        if (d[0] & io::TX_FIRST != 0) == meta {
                            self.violations_push("the first flag in the wrong descriptor");
                        }
                    }
                    let len = (d[0] & io::TX_LEN_MASK) as usize;
                    if len > 0 {
                        let pa = u64::from(d[2]) | u64::from(d[3] & io::TX_ADDR_HI_MASK) << 32;
                        body.push((pa, len));
                    }
                    if d[0] & io::TX_LAST != 0 {
                        closed = true;
                        break;
                    }
                }
                if line == first_line {
                    // The header sits after the descriptors of the first line.
                    if hdr_len > entry - crate::llq::BEFORE * crate::llq::DESC {
                        self.violations_push("a header longer than the first line holds");
                        return;
                    }
                    for k in crate::llq::BEFORE * 2..line_words {
                        header.extend_from_slice(&word(self, line, k).to_le_bytes());
                    }
                    header.truncate(hdr_len);
                }
                line = line.wrapping_add(1);
                slot = 0;
            }
            let mut frame = header.clone();
            for &(pa, len) in &body {
                self.check_pa(pa, "a body of sending");
                frame.extend_from_slice(&self.mem_get(self.va(pa), len));
            }
            let wire = self.device_sums(&descs, &frame);
            self.llq_wire.push(wire);
            if self.mtu != 0 && frame.len() > self.mtu as usize + 14 {
                self.violations_push("a frame of sending longer than the MTU");
            }
            self.llq_descs.push(descs);
            self.llq_headers.push(header);
            self.sent.push(frame);
            at = line;
            self.sqs[i].head = at;
            let mut c = vec_of(io::TX_CDESC);
            c[io::TX_CDESC_REQ_ID..][..2].copy_from_slice(&(req as u16).to_le_bytes());
            if self.scenario.lose_tx_completions {
                self.held.push((usize::from(q.cq), c));
                continue;
            }
            self.post(usize::from(q.cq), c, |e, p| {
                e[io::TX_CDESC_FLAGS] = u8::from(p);
            });
        }
    }

    /// What the device does with the sums of a frame it read: a meta descriptor with the store
    /// flag is kept for the frames that follow, and a frame that asks for the sum of its segment
    /// (`l4_csum_enable`) is summed by the lengths of the meta descriptor in it or, with none,
    /// the one the device holds. The sum goes in the frame as the device writes it: with the
    /// partial flag the field holds the pseudo-header sum already and the segment is added to
    /// it, without it the device makes the pseudo-header sum from the IP header.
    fn device_sums(&mut self, descs: &[[u32; 4]], sent: &[u8]) -> Vec<u8> {
        let mut frame = sent.to_vec();
        let own = descs
            .first()
            .filter(|d| d[0] & io::TX_META_DESC != 0)
            .copied();
        if let Some(d) = own
            && d[0] & 1 << 21 != 0
        {
            self.llq_meta = Some(d[2]);
        }
        let Some(first) = descs.iter().find(|d| d[0] & io::TX_META_DESC == 0) else {
            return frame;
        };
        if first[1] & 1 << 14 == 0 {
            return frame;
        }
        let Some(meta) = own.map(|d| d[2]).or(self.llq_meta) else {
            self.violations_push("a sum asked for with no meta descriptor sent or held");
            return frame;
        };
        let (l3_len, l3_off) = ((meta & 0xFF) as usize, (meta >> 8 & 0xFF) as usize);
        let proto = first[1] >> 8 & 0x1F;
        let l4 = l3_off + l3_len;
        let at = l4 + if proto == 12 { 16 } else { 6 };
        if l3_len < 20 || !(proto == 12 || proto == 13) || frame.len() < at + 2 {
            self.violations_push("a sum asked for with a meta descriptor that does not fit");
            return frame;
        }
        let end = (l3_off
            + usize::from(u16::from_be_bytes([frame[l3_off + 2], frame[l3_off + 3]])))
        .min(frame.len());
        let word =
            |b: &[u8], i: usize| u32::from(b[i]) << 8 | u32::from(*b.get(i + 1).unwrap_or(&0));
        let seed = if first[1] & 1 << 17 != 0 {
            word(&frame, at)
        } else {
            (12..20)
                .step_by(2)
                .map(|i| word(&frame, l3_off + i))
                .sum::<u32>()
                + (end - l4) as u32
                + if proto == 12 { 6 } else { 17 }
        };
        frame[at] = 0;
        frame[at + 1] = 0;
        let mut sum = seed;
        for i in (l4..end).step_by(2) {
            sum += word(&frame, i);
        }
        while sum > 0xFFFF {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        frame[at..at + 2].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        self.llq_summed += 1;
        frame
    }

    /// A frame from the wire into the next descriptor of receiving, or into as many as it
    /// takes when it is longer than the buffer of one (each completes on its own, the first
    /// with the first flag and the last with the last flag). A frame longer than the MTU, or
    /// one that finds fewer descriptors than it needs, is dropped whole.
    fn receive(&mut self, frame: &[u8]) -> bool {
        let Some(i) = self.sq_of(true) else {
            return false;
        };
        let q = self.sqs[i];
        if q.head == q.tail || (self.mtu != 0 && frame.len() > self.mtu as usize + 14) {
            self.rx_dropped += 1;
            return false;
        }
        let mut left = frame;
        let mut at = q.head;
        let mut first = true;
        let mut pieces = 0;
        // The length of each buffer is its own descriptor's: the frame goes into as many
        // as it fills, checked before anything is written.
        let mut plan = Vec::new();
        while first || !left.is_empty() {
            if at == q.tail {
                self.rx_dropped += 1;
                return false;
            }
            let slot = usize::from(at % io::DEPTH);
            let va = self.va(q.base) + slot * io::RX_DESC;
            let d = self.mem_get(va, io::RX_DESC);
            let phase = u8::from((at / io::DEPTH).is_multiple_of(2));
            if d[io::RX_DESC_CTRL] & io::RX_CTRL_PHASE != phase {
                self.violations_push("a descriptor of receiving with the wrong phase");
                return false;
            }
            let length = usize::from(u16::from_le_bytes([d[0], d[1]]));
            let req = u16::from_le_bytes([d[io::RX_DESC_REQ_ID], d[io::RX_DESC_REQ_ID + 1]]);
            let pa = u64::from(u32::from_le_bytes(d[8..12].try_into().unwrap()))
                | u64::from(u16::from_le_bytes([d[12], d[13]])) << 32;
            self.check_pa(pa, "a buffer of receiving");
            let take = left.len().min(length);
            plan.push((pa, req, left[..take].to_vec()));
            left = &left[take..];
            at = at.wrapping_add(1);
            first = false;
            pieces += 1;
        }
        for (k, (pa, req, bytes)) in plan.into_iter().enumerate() {
            let va = self.va(pa);
            self.mem_put(va, &bytes);
            let mut c = vec_of(io::RX_CDESC);
            c[io::RX_CDESC_LENGTH..][..2].copy_from_slice(&(bytes.len() as u16).to_le_bytes());
            c[io::RX_CDESC_REQ_ID..][..2].copy_from_slice(&req.to_le_bytes());
            let mut status = 0;
            if k == 0 {
                status |= io::RX_STATUS_FIRST;
            }
            if k + 1 == pieces {
                status |= io::RX_STATUS_LAST;
                if self.sum_checked {
                    status |= io::RX_STATUS_L4_CSUM_CHECKED;
                }
            }
            c[0..4].copy_from_slice(&status.to_le_bytes());
            self.post(usize::from(q.cq), c, |e, p| {
                let mut w = u32::from_le_bytes(e[0..4].try_into().unwrap());
                w = w & !io::RX_STATUS_PHASE | u32::from(p) << 24;
                e[0..4].copy_from_slice(&w.to_le_bytes());
            });
        }
        self.sqs[i].head = at;
        true
    }

    fn get_feature(&mut self, id: u8, out: &mut [u8; adm::ENTRY]) -> u8 {
        let body = &mut out[adm::ACQ_DATA..];
        let put32 =
            |b: &mut [u8], at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
        match id {
            adm::DEVICE_ATTRIBUTES => {
                let mut features = 0u32;
                for f in [
                    adm::DEVICE_ATTRIBUTES,
                    adm::MAX_QUEUES_EXT,
                    adm::HW_HINTS,
                    adm::STATELESS_OFFLOAD_CONFIG,
                    adm::MTU,
                    adm::AENQ_CONFIG,
                    adm::LINK_CONFIG,
                ] {
                    features |= 1 << f;
                }
                if self.scenario.llq {
                    features |= 1 << adm::LLQ;
                }
                put32(body, adm::ATTR_IMPL_ID, 3);
                put32(body, adm::ATTR_VERSION, 0x0001_0000);
                put32(body, adm::ATTR_SUPPORTED, features);
                let caps = if self.scenario.eni_stats {
                    1 << adm::CAP_ENI_STATS
                } else {
                    0
                };
                put32(body, adm::ATTR_CAPABILITIES, caps);
                put32(body, adm::ATTR_PHYS_WIDTH, self.scenario.dma_width);
                body[adm::ATTR_MAC..adm::ATTR_MAC + 6]
                    .copy_from_slice(&[0x06, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f]);
                put32(body, adm::ATTR_MAX_MTU, 9001);
            }
            adm::MAX_QUEUES_EXT => {
                for (at, v) in [
                    (adm::QEXT_TX_SQ_NUM, 2u32),
                    (adm::QEXT_TX_CQ_NUM, 2),
                    (adm::QEXT_RX_SQ_NUM, 2),
                    (adm::QEXT_RX_CQ_NUM, 2),
                    (adm::QEXT_TX_SQ_DEPTH, 1024),
                    (adm::QEXT_TX_CQ_DEPTH, 1024),
                    (adm::QEXT_RX_SQ_DEPTH, 1024),
                    (adm::QEXT_RX_CQ_DEPTH, 1024),
                ] {
                    put32(body, at, v);
                }
            }
            adm::AENQ_CONFIG => {
                let all = 1u32 << adm::AENQ_LINK_CHANGE
                    | 1 << adm::AENQ_FATAL_ERROR
                    | 1 << adm::AENQ_WARNING
                    | 1 << adm::AENQ_NOTIFICATION
                    | 1 << adm::AENQ_KEEP_ALIVE
                    | 1 << adm::AENQ_DEVICE_REQUEST_RESET;
                put32(body, adm::AENQ_SUPPORTED, all);
                put32(body, adm::AENQ_ENABLED, 0);
            }
            adm::STATELESS_OFFLOAD_CONFIG => {
                put32(body, adm::OFFLOAD_TX, 0x3);
                put32(body, adm::OFFLOAD_RX_SUPPORTED, 0x7);
            }
            adm::HW_HINTS => {
                body[adm::HINT_MMIO_READ..][..2]
                    .copy_from_slice(&self.scenario.hint_mmio_ms.to_le_bytes());
                body[adm::HINT_WATCHDOG..][..2].copy_from_slice(&6_000u16.to_le_bytes());
                body[adm::HINT_MISSING_TX..][..2]
                    .copy_from_slice(&self.scenario.hint_missing_tx_ms.to_le_bytes());
                body[adm::HINT_MISSING_TX_COUNT..][..2]
                    .copy_from_slice(&self.scenario.hint_missing_tx_count.to_le_bytes());
            }
            adm::LLQ => {
                put32(body, adm::LLQ_MAX_NUM, 4);
                put32(body, adm::LLQ_MAX_DEPTH, 1024);
                let put16 = |b: &mut [u8], at: usize, v: u16| {
                    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
                };
                put16(body, adm::LLQ_HEADER_LOCATION, adm::LLQ_INLINE_HEADER);
                put16(body, adm::LLQ_ENTRY_SUPPORTED, self.scenario.llq_entries);
                put16(body, adm::LLQ_BEFORE_SUPPORTED, adm::LLQ_BEFORE_2 | 4);
                put16(body, adm::LLQ_STRIDE_SUPPORTED, adm::LLQ_MULTIPLE_DESCS | 1);
                put16(body, adm::LLQ_ACCEL_FLAGS, self.scenario.llq_accel);
                put16(body, adm::LLQ_ACCEL_BURST, self.scenario.llq_burst_bytes);
            }
            adm::LINK_CONFIG => put32(body, adm::LINK_SPEED, 25_000),
            _ => return adm::UNSUPPORTED_OPCODE,
        }
        adm::SUCCESS
    }

    fn set_feature(&mut self, cmd: &[u8; adm::ENTRY]) -> u8 {
        let word = |at: usize| u32::from_le_bytes(cmd[at..at + 4].try_into().unwrap());
        match cmd[adm::FEAT_ID] {
            adm::AENQ_CONFIG => {
                self.enabled_groups = word(adm::FEAT_DATA + adm::AENQ_ENABLED);
                if self.scenario.link_event && self.enabled_groups & 1 << adm::AENQ_LINK_CHANGE != 0
                {
                    self.link_pending = true;
                }
                self.next_keep_ns = self.now + 1_000 * MS;
            }
            adm::MTU => self.mtu = word(adm::FEAT_DATA + adm::MTU_VALUE),
            adm::LLQ => {
                let half = |at: usize| {
                    u16::from_le_bytes([cmd[adm::FEAT_DATA + at], cmd[adm::FEAT_DATA + at + 1]])
                };
                let entry = match half(adm::LLQ_ENTRY_ENABLED) {
                    x if x == adm::LLQ_ENTRY_128 => 128,
                    x if x == adm::LLQ_ENTRY_256 => 256,
                    _ => 0,
                };
                if half(adm::LLQ_HEADER_ENABLED) != adm::LLQ_INLINE_HEADER
                    || entry == 0
                    || half(adm::LLQ_ENTRY_ENABLED) & self.scenario.llq_entries == 0
                    || half(adm::LLQ_BEFORE_ENABLED) != adm::LLQ_BEFORE_2
                    || half(adm::LLQ_STRIDE_ENABLED) != adm::LLQ_MULTIPLE_DESCS
                    || half(adm::LLQ_ACCEL_FLAGS) & !self.scenario.llq_accel != 0
                {
                    self.violations_push("LLQ set with a setting the device does not list");
                    return adm::ILLEGAL_PARAMETER;
                }
                self.llq_set = Some((entry, half(adm::LLQ_ACCEL_FLAGS)));
            }
            adm::HOST_ATTR_CONFIG => {
                // As the device: OS type 0 is refused.
                let pa = u64::from(word(adm::FEAT_DATA + adm::HOST_OS_INFO_BA))
                    | u64::from(u16::from_le_bytes([
                        cmd[adm::FEAT_DATA + adm::HOST_OS_INFO_BA + 4],
                        cmd[adm::FEAT_DATA + adm::HOST_OS_INFO_BA + 5],
                    ])) << 32;
                let page = self.mem_get(self.va(pa), 16);
                if page[..4] == [0; 4] {
                    return adm::ILLEGAL_PARAMETER;
                }
                self.host_info = Some(page.try_into().unwrap());
            }
            _ => return adm::UNSUPPORTED_OPCODE,
        }
        adm::SUCCESS
    }

    /// Puts the due answers in the completion queue, with the phase.
    fn deliver(&mut self) {
        while self.answers.first().is_some_and(|a| a.due_ns <= self.now) {
            let mut a = self.answers.remove(0);
            let slot = usize::from(self.acq_tail & (adm::ADMIN_DEPTH - 1));
            a.entry[adm::ACQ_FLAGS] = self.acq_phase;
            let va = self.va(self.acq_base) + slot * adm::ENTRY;
            self.mem_put(va, &a.entry);
            self.acq_tail = self.acq_tail.wrapping_add(1);
            if self.acq_tail & (adm::ADMIN_DEPTH - 1) == 0 {
                self.acq_phase ^= 1;
            }
        }
    }

    /// Posts an event when the driver has left room: the entries the driver
    /// gave back are `aenq_head_db - depth` in all.
    fn post_event(&mut self, group: u16, data: &[u8]) -> bool {
        // The device posts nothing before the driver rings the head doorbell.
        if self.aenq_base == 0 || self.aenq_head_db == 0 {
            return false;
        }
        let depth = u32::from(adm::EVENT_DEPTH);
        let given_back = self.aenq_head_db.wrapping_sub(depth) & 0xFFFF;
        let posted = u32::from(self.aenq_tail);
        if posted.wrapping_sub(given_back) & 0xFFFF >= depth {
            return false;
        }
        let slot = usize::from(self.aenq_tail & (adm::EVENT_DEPTH - 1));
        let mut entry = [0u8; adm::ENTRY];
        entry[adm::AENQ_GROUP..][..2].copy_from_slice(&group.to_le_bytes());
        entry[adm::AENQ_FLAGS] = self.aenq_phase;
        entry[adm::AENQ_DATA..][..data.len()].copy_from_slice(data);
        let va = self.va(self.aenq_base) + slot * adm::ENTRY;
        self.mem_put(va, &entry);
        self.aenq_tail = self.aenq_tail.wrapping_add(1);
        if self.aenq_tail & (adm::EVENT_DEPTH - 1) == 0 {
            self.aenq_phase ^= 1;
        }
        self.raise(0);
        true
    }

    fn tick(&mut self) {
        if let Some(until) = self.reset_until
            && self.now >= until
            && !self.scenario.reset_never_ends
        {
            self.finish_reset();
        }
        if self.in_reset() {
            // Answers still in flight land in the old rings.
            self.deliver();
            if self.stale_due.is_some_and(|t| self.now >= t) && self.acq_base != 0 {
                self.stale_due = None;
                let mut entry = [0u8; adm::ENTRY];
                entry[adm::ACQ_FLAGS] = 1;
                entry[adm::ACQ_COMMAND] = 1;
                let va = self.va(self.acq_base) + adm::ENTRY;
                self.mem_put(va, &entry);
            }
            return;
        }
        self.deliver();
        if self.link_pending && self.post_event(adm::AENQ_LINK_CHANGE, &1u32.to_le_bytes()) {
            self.link_pending = false;
        }
        let groups = self.enabled_groups;
        if groups & 1 << adm::AENQ_KEEP_ALIVE != 0
            && !self.scenario.no_keep_alive
            && self.now >= self.next_keep_ns
        {
            let mut data = [0u8; 24];
            data[0..8].copy_from_slice(&(self.keep_sent * 2).to_le_bytes());
            data[8..16].copy_from_slice(&self.keep_sent.to_le_bytes());
            if self.post_event(adm::AENQ_KEEP_ALIVE, &data) {
                self.keep_sent += 1;
            }
            self.next_keep_ns += 1_000 * MS;
        }
        if let Some(t) = self.scenario.fatal_event_at_ns
            && self.now >= t
        {
            self.scenario.fatal_event_at_ns = None;
            self.post_event(adm::AENQ_FATAL_ERROR, &[]);
        }
        let _ = (
            self.aq_caps,
            self.acq_caps,
            self.aenq_caps,
            self.intr_mask,
            self.revision,
        );
    }
}

/// A zeroed region of `len` bytes on the host's heap, whose "physical"
/// address is `pa`, for the model and the driver to share.
pub fn region(len: usize, pa: u64) -> Region {
    let words = std::vec![0u64; len / 8].leak();
    Region {
        va: words.as_mut_ptr() as usize,
        pa,
        len,
    }
}

fn vec_of(n: usize) -> Vec<u8> {
    std::vec![0u8; n]
}
