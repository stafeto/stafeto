// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The switch's side of a consumer's ring object. The switch keeps its own
//! `fill_tail`, `done_head` and `tx_tail`; the three indices the consumer
//! writes are read once per step into locals (`poll`), and every rule of
//! the layout is checked on those copies. A violation breaks the ring: it
//! is told once and the ring takes and gives nothing after it.

use core::sync::atomic::{AtomicU32, Ordering, fence};
use proto_net::switch::{self as sw, CELL, Layout, PAGE};

/// Memory the switch reads and writes: the mapped ring object.
#[derive(Clone, Copy)]
pub struct Mem {
    base: *mut u8,
    len: usize,
}

// SAFETY: the memory is shared on purpose; every access below is a copy or an atomic word.
unsafe impl Send for Mem {}

impl Mem {
    /// # Safety
    /// `base` is valid for reads and writes of `len` bytes and 4-aligned for as long as
    /// the `Mem` or a copy is used.
    pub const unsafe fn new(base: *mut u8, len: usize) -> Mem {
        Mem { base, len }
    }

    fn word(&self, at: usize) -> &AtomicU32 {
        assert!(at.is_multiple_of(4) && at + 4 <= self.len);
        // SAFETY: in bounds and aligned (checked); the word is atomic.
        unsafe { &*(self.base.add(at) as *const AtomicU32) }
    }

    pub fn load(&self, at: usize) -> u32 {
        self.word(at).load(Ordering::Acquire)
    }

    pub fn store(&self, at: usize, v: u32) {
        self.word(at).store(v, Ordering::Release)
    }

    pub fn read(&self, at: usize, out: &mut [u8]) {
        assert!(at + out.len() <= self.len);
        // SAFETY: in bounds; the buffers do not overlap.
        unsafe { core::ptr::copy_nonoverlapping(self.base.add(at), out.as_mut_ptr(), out.len()) }
    }

    pub fn write(&self, at: usize, data: &[u8]) {
        assert!(at + data.len() <= self.len);
        // SAFETY: in bounds; the buffers do not overlap.
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), self.base.add(at), data.len()) }
    }
}

/// Whether an entry with these flags may be a frame longer than a cell: the sum the device
/// completes goes with a large frame as with a small one (the stack of a consumer on an interface
/// of large frames flags its segments `TX_SUM` whatever their length). Refused under
/// `break-sum-big-refused`, which was the rule once and left every large segment of such a
/// consumer unsent.
fn big_flags(flags: u16) -> bool {
    flags == sw::TX_FLAGS || flags == sw::TX_SUM && !cfg!(feature = "break-sum-big-refused")
}

/// The rule a consumer broke.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Violation {
    Fill,
    Done,
    Tx,
    Cell,
    /// A packet of the loopback network with an address outside 127.0.0.0/8.
    Loop,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Poll {
    Live,
    /// The ring broke now; told once.
    Broke(Violation),
    Broken,
}

/// What one take from TX gave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tx {
    Empty,
    /// A frame of this length is in the buffer.
    Frame(usize),
    /// A frame of this length whose TCP sum is not computed (`TX_SUM`).
    Sum(usize),
    /// A packet of the loopback network of this length (`TX_LOOP`).
    Loop(usize),
    /// A frame of the segmentation offload (`TX_SUM | TX_TSO`): its first `TSO_HEAD_MAX` bytes
    /// (or all of a shorter frame) are in the buffer, the rest stays in the cells (`tso_read`)
    /// until `tso_done`. The entries stay in TX meanwhile.
    Tso {
        len: usize,
        mss: u16,
    },
    /// A frame of consumer cells the device reads where they lie (`ConsumerRing::take_tx_zc`):
    /// its first `head` bytes are in the buffer, checked as headers; the entries stay in TX until
    /// the device completes the frame (`zc_complete`).
    Cells(ZcFrame),
    /// An entry with flags or a spare or a length the cell cannot hold: dropped.
    Refused,
}

/// A frame taken without copy: its length, the bytes of its headers in the buffer, whether the
/// entry said `TX_SUM`, the entries it holds, and the offset of its first cell in the object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZcFrame {
    pub len: usize,
    pub head: usize,
    pub sum: bool,
    pub k: u32,
    pub cell: usize,
}

/// The most bytes of headers a frame of the zero-copy path has: Ethernet, IPv4 without options and
/// TCP with the longest options.
pub const ZC_HEAD_MAX: usize = 14 + 20 + 60;
/// The frames of one consumer the device may hold at a time: as many as the buffers of sending a
/// consumer may hold (`routed::consumer_cap`, at most `TX_BUFFERS - JUMBO_STACK_SHARE`, one
/// buffer for each frame), so that the share of buffers is the limit and this is none. A smaller
/// number would stop the frames of a ring while the switch still counts them as work (its last
/// look finds them, and it runs the pass again at once, over and over, until the device
/// completes a frame): the passes of the switch came twice as many with the bodies from the cells
/// (`break-zc-fly-small`).
pub const ZC_FLY: usize = if cfg!(feature = "break-zc-fly-small") {
    32
} else {
    192
};

/// The bytes of the headers of the frame in `head` (its first bytes) the zero-copy path gives
/// the device in the line: Ethernet, IPv4 without options and TCP or UDP. None for any other
/// frame, which the copy path handles.
pub fn zc_header_len(head: &[u8], len: usize) -> Option<usize> {
    if head.len() < 14 + 20 || head[12..14] != [0x08, 0x00] || head[14] != 0x45 {
        return None;
    }
    let h = match head[23] {
        6 => {
            let off = usize::from(*head.get(14 + 20 + 12)? >> 4) * 4;
            if !(20..=60).contains(&off) {
                return None;
            }
            14 + 20 + off
        }
        17 => 14 + 20 + 8,
        _ => return None,
    };
    (h <= len && h <= head.len()).then_some(h)
}

pub struct ConsumerRing {
    mem: Mem,
    pub layout: Layout,
    fill_tail: u32,
    done_head: u32,
    tx_tail: u32,
    fill_head: u32,
    tx_head: u32,
    done_tail: u32,
    broken: Option<Violation>,
    told: bool,
    /// The entries of the frame of the segmentation offload the switch holds (0: none).
    held: u32,
    /// The addresses of the pages of the cells for the device, when the stack pinned the ring
    /// (`set_zc`), and the frames the device holds now: their entries in order (`fly`), and the
    /// entries after `tx_tail` they take (`zc_ahead`).
    zc: Option<&'static super::zc::Table>,
    zc_ahead: u32,
    fly: [u8; ZC_FLY],
    /// The frames whose entries wait only for the ones before them (`zc_finish_last`).
    fly_done: [bool; ZC_FLY],
    /// The device holds the frame (it completes it); false for one that never went to the device.
    fly_dev: [bool; ZC_FLY],
    fly_head: usize,
    fly_len: usize,
    /// The slots of `fly` of the frames the device holds, oldest first: the device completes them
    /// in this order, and a completion is one step (no search).
    devq: [u8; ZC_FLY],
    devq_head: usize,
    devq_len: usize,
    /// The consumer leaves while the device holds frames of it: nothing more is taken.
    pub closing: bool,
    /// The longest frame the consumer's interface takes and sends (the Ethernet header and its
    /// MTU); `FRAME_MAX` until ATTACH says more (`set_max_frame`).
    max_frame: usize,
    pub rx_full: u32,
    pub refused: u32,
    /// Frames of the wire longer than `max_frame`, dropped here.
    pub rx_long: u32,
}

impl ConsumerRing {
    /// The ring over `mem`; the sizes go to line 0 for whoever debugs.
    pub fn new(mem: Mem, layout: Layout) -> Option<ConsumerRing> {
        if mem.len < layout.total() {
            return None;
        }
        for (i, v) in [sw::VERSION, layout.rx_slots, layout.tx_slots, CELL as u32]
            .into_iter()
            .enumerate()
        {
            mem.store(sw::SIZES + 4 * i, v);
        }
        Some(ConsumerRing {
            mem,
            layout,
            fill_tail: 0,
            done_head: 0,
            tx_tail: 0,
            fill_head: 0,
            tx_head: 0,
            done_tail: 0,
            broken: None,
            told: false,
            held: 0,
            zc: None,
            zc_ahead: 0,
            fly: [0; ZC_FLY],
            fly_done: [false; ZC_FLY],
            fly_dev: [false; ZC_FLY],
            fly_head: 0,
            fly_len: 0,
            devq: [0; ZC_FLY],
            devq_head: 0,
            devq_len: 0,
            closing: false,
            max_frame: sw::FRAME_MAX,
            rx_full: 0,
            refused: 0,
            rx_long: 0,
        })
    }

    /// The consumer's interface carries frames up to `bytes` (`sw::FRAME_MAX` to `sw::BIG_FRAME_MAX`):
    /// the longest frame of its TX the switch takes and the longest it delivers.
    pub fn set_max_frame(&mut self, bytes: usize) {
        self.max_frame = bytes.clamp(sw::FRAME_MAX, sw::BIG_FRAME_MAX);
    }

    pub fn max_frame(&self) -> usize {
        self.max_frame
    }

    /// The switch's own DONE index: frames delivered so far.
    pub fn done_head(&self) -> u32 {
        self.done_head
    }

    pub fn is_broken(&self) -> bool {
        self.broken.is_some()
    }

    /// The consumer broke a rule of the layout the entry's content shows (the checks of the
    /// indices break the ring in `poll`): the ring is disabled, as for a bad index.
    pub fn break_with(&mut self, v: Violation) {
        self.broken.get_or_insert(v);
    }

    /// The one read of the consumer's indices for this step, and the check.
    pub fn poll(&mut self) -> Poll {
        if self.broken.is_none() {
            self.fill_head = self.mem.load(sw::FILL_HEAD);
            self.tx_head = self.mem.load(sw::TX_HEAD);
            self.done_tail = self.mem.load(sw::DONE_TAIL);
            let (rx, tx) = (self.layout.rx_slots, self.layout.tx_slots);
            if self.fill_head.wrapping_sub(self.fill_tail) > rx {
                self.break_with(Violation::Fill);
            } else if self.tx_head.wrapping_sub(self.tx_tail) > tx {
                self.break_with(Violation::Tx);
            } else if self.done_head.wrapping_sub(self.done_tail) > rx {
                self.break_with(Violation::Done);
            }
        }
        match self.broken {
            None => Poll::Live,
            Some(v) if !self.told => {
                self.told = true;
                Poll::Broke(v)
            }
            Some(_) => Poll::Broken,
        }
    }

    /// Free cells of receiving the consumer has put in FILL.
    pub fn fill_avail(&self) -> u32 {
        if self.is_broken() {
            0
        } else {
            self.fill_head.wrapping_sub(self.fill_tail)
        }
    }

    fn take_fill(&mut self) -> Option<u16> {
        if self.fill_avail() == 0 {
            return None;
        }
        let cell = self.mem.load(self.layout.fill_entry(self.fill_tail));
        if cell >= self.layout.rx_slots {
            self.break_with(Violation::Cell);
            return None;
        }
        self.fill_tail = self.fill_tail.wrapping_add(1);
        Some(cell as u16)
    }

    /// Copies `frame` into a free cell and tells DONE; false (and `rx_full`
    /// grows) when FILL has no cell or DONE no room. A frame longer than a cell
    /// takes `cells(len)` of them: one entry for each, in the order of the bytes, every
    /// entry but the last flagged `DONE_MORE`, all of them there before DONE moves; all or
    /// nothing. A frame longer than the consumer's interface takes is dropped (`rx_long`).
    pub fn deliver(&mut self, frame: &[u8], flags: u16) -> bool {
        if frame.len() > self.max_frame {
            self.rx_long = self.rx_long.wrapping_add(1);
            return false;
        }
        let k = sw::cells(frame.len());
        let used = self.done_head.wrapping_sub(self.done_tail);
        let room = used <= self.layout.rx_slots && self.layout.rx_slots - used >= k;
        if !room || self.is_broken() || self.fill_avail() < k {
            self.rx_full = self.rx_full.wrapping_add(1);
            return false;
        }
        for (i, piece) in frame.chunks(CELL).enumerate() {
            let Some(cell) = self.take_fill() else {
                // A cell out of range broke the ring above: the entries written stay unpublished.
                self.rx_full = self.rx_full.wrapping_add(1);
                return false;
            };
            self.mem.write(self.layout.rx_cell(u32::from(cell)), piece);
            let more = if (i as u32) + 1 < k { sw::DONE_MORE } else { 0 };
            let entry = sw::Done {
                cell,
                len: piece.len() as u16,
                flags: flags | more,
            };
            self.mem.write(
                self.layout
                    .done_entry(self.done_head.wrapping_add(i as u32)),
                &entry.to_bytes(),
            );
        }
        self.done_head = self.done_head.wrapping_add(k);
        self.mem.store(sw::DONE_HEAD, self.done_head);
        true
    }

    /// Takes the next frame of TX into `out`. A frame of the segmentation offload comes as
    /// `Tso` with its headers in `out` and holds its entries until `tso_done`; nothing else is
    /// taken meanwhile.
    pub fn take_tx(&mut self, out: &mut [u8]) -> Tx {
        // Entries the device holds are not taken again.
        if self.zc_ahead > 0 {
            return Tx::Empty;
        }
        while !self.is_broken() && self.held == 0 && self.tx_head != self.tx_tail {
            // Two atomic reads, so that the length checked is the length used.
            let at = self.layout.tx_entry(self.tx_tail);
            let (word0, word1) = (self.mem.load(at), self.mem.load(at + 4));
            let e = sw::TxEntry {
                len: word0 as u16,
                flags: (word0 >> 16) as u16,
                spare: word1,
            };
            let queued = self.tx_head.wrapping_sub(self.tx_tail);
            if e.flags == sw::TX_PAD {
                // The cells to the end of the array, so that the next frame of the offload lies
                // in a row. Anything else about it breaks the ring.
                let rest = self.layout.tx_to_end(self.tx_tail);
                if e.len != 0 || e.spare != rest || rest >= sw::TSO_CELLS_MAX || queued < rest {
                    self.break_with(Violation::Tx);
                    return Tx::Empty;
                }
                self.tx_tail = self.tx_tail.wrapping_add(rest);
                continue;
            }
            if e.flags == sw::TX_SUM | sw::TX_TSO {
                return self.take_tso(e, queued, out);
            }
            if big_flags(e.flags) && usize::from(e.len) > CELL && self.max_frame > CELL {
                return self.take_big(e, queued, out);
            }
            let cell = self.layout.tx_cell(self.tx_tail);
            self.tx_tail = self.tx_tail.wrapping_add(1);
            if !matches!(e.flags, sw::TX_FLAGS | sw::TX_SUM | sw::TX_LOOP)
                || e.spare != 0
                || usize::from(e.len) > CELL
            {
                return Tx::Refused;
            }
            if usize::from(e.len) > out.len() {
                return Tx::Refused;
            }
            self.mem.read(cell, &mut out[..usize::from(e.len)]);
            return match e.flags {
                sw::TX_LOOP => Tx::Loop(usize::from(e.len)),
                sw::TX_SUM if !cfg!(feature = "break-drop-tx-sum") => Tx::Sum(usize::from(e.len)),
                _ => Tx::Frame(usize::from(e.len)),
            };
        }
        Tx::Empty
    }

    /// The entry of a frame longer than a cell at `tx_tail` (`TX_FLAGS` or `TX_SUM`, `queued`
    /// entries published): it takes `cells(len)` entries in a row, as a frame of the offload does. The
    /// shape of the run breaks the ring (a length past `BIG_FRAME_MAX`, a spare, fewer entries than
    /// the length needs, a run over the end of the array, a continuation that is not zero). A
    /// frame the consumer's interface does not carry (`max_frame`) is refused and its entries are
    /// freed; any other is copied whole into `out`.
    fn take_big(&mut self, e: sw::TxEntry, queued: u32, out: &mut [u8]) -> Tx {
        let len = usize::from(e.len);
        let k = sw::cells(len);
        let fits = len <= sw::BIG_FRAME_MAX
            && e.spare == 0
            && queued >= k
            && self.layout.tx_run_fits(self.tx_tail, k);
        let zero = fits
            && (1..k).all(|i| {
                let at = self.layout.tx_entry(self.tx_tail.wrapping_add(i));
                self.mem.load(at) == 0 && self.mem.load(at + 4) == 0
            });
        if !zero {
            self.break_with(Violation::Tx);
            return Tx::Empty;
        }
        let cell = self.layout.tx_cell(self.tx_tail);
        self.tx_tail = self.tx_tail.wrapping_add(k);
        if len > self.max_frame || len > out.len() {
            return Tx::Refused;
        }
        self.mem.read(cell, &mut out[..len]);
        if e.flags == sw::TX_SUM {
            Tx::Sum(len)
        } else {
            Tx::Frame(len)
        }
    }

    /// The entry of a frame of the segmentation offload at `tx_tail`, `queued` entries
    /// published. The shape of the run breaks the ring (a length past `TSO_FRAME_MAX`, fewer
    /// entries than the length needs, a run over the end of the array, a continuation that is
    /// not zero); the MSS and the length of the headers refuse the frame, and its entries are
    /// freed.
    fn take_tso(&mut self, e: sw::TxEntry, queued: u32, out: &mut [u8]) -> Tx {
        let len = usize::from(e.len);
        let k = sw::cells(len);
        let fits =
            len <= sw::TSO_FRAME_MAX && queued >= k && self.layout.tx_run_fits(self.tx_tail, k);
        let zero = fits
            && (1..k).all(|i| {
                let at = self.layout.tx_entry(self.tx_tail.wrapping_add(i));
                self.mem.load(at) == 0 && self.mem.load(at + 4) == 0
            });
        if !zero {
            self.break_with(Violation::Tx);
            return Tx::Empty;
        }
        let mss = e.spare;
        if !(u32::from(sw::TSO_MSS_MIN)..=sw::TSO_MSS_MAX).contains(&mss) || len < sw::TSO_HEAD_MIN
        {
            self.tx_tail = self.tx_tail.wrapping_add(k);
            return Tx::Refused;
        }
        let head = len.min(sw::TSO_HEAD_MAX);
        self.mem
            .read(self.layout.tx_cell(self.tx_tail), &mut out[..head]);
        self.held = k;
        Tx::Tso {
            len,
            mss: mss as u16,
        }
    }

    /// Frame bytes `from..from + out.len()` of the frame of the segmentation offload held now
    /// (`Tx::Tso`), read from the consumer's cells. The consumer may change them meanwhile:
    /// what is read is what goes out, and a change only damages its own stream.
    pub fn tso_read(&self, from: usize, out: &mut [u8]) {
        debug_assert!(self.held > 0 && from + out.len() <= self.held as usize * CELL);
        self.mem.read(self.layout.tx_cell(self.tx_tail) + from, out);
    }

    /// The frame held is gone (sent, or refused after its headers): its entries are free.
    pub fn tso_done(&mut self) {
        self.tx_tail = self.tx_tail.wrapping_add(self.held);
        self.held = 0;
    }

    /// The ring has its cells pinned for the device: `table` holds their addresses once whole.
    pub fn set_zc(&mut self, table: &'static super::zc::Table) {
        self.zc = Some(table);
    }

    /// The pages of the array of cells.
    fn cell_pages(&self) -> usize {
        self.layout.tx_slots as usize * CELL / PAGE
    }

    /// Whether the device may read the cells: the table of their addresses is whole.
    pub fn zc_ready(&self) -> bool {
        self.zc.is_some_and(|t| t.filled() >= self.cell_pages())
    }

    /// The frames of this ring the device holds.
    pub fn zc_in_flight(&self) -> usize {
        self.fly_len
    }

    /// A pad behind outstanding frames holds no DMA data. Charge it to
    /// the newest outstanding slot so TX_TAIL still advances in order.
    /// Only one entry is examined; take_tx_zc checks the following frame.
    pub fn queue_pad(&mut self) -> bool {
        if self.fly_len == 0 || self.held != 0 || self.is_broken() {
            return false;
        }
        let at = self.tx_tail.wrapping_add(self.zc_ahead);
        let rest = self.layout.tx_to_end(at);
        if rest >= sw::TSO_CELLS_MAX || self.tx_head.wrapping_sub(at) < rest {
            return false;
        }
        let entry = self.layout.tx_entry(at);
        if self.mem.load(entry) != u32::from(sw::TX_PAD) << 16
            || self.mem.load(entry + 4) != rest
            || cfg!(feature = "break-zc-pad-wait")
        {
            return false;
        }
        let last = if cfg!(feature = "break-zc-pad-oldest") {
            self.fly_head
        } else {
            (self.fly_head + self.fly_len - 1) % ZC_FLY
        };
        let Ok(k) = u8::try_from(u32::from(self.fly[last]) + rest) else {
            return false;
        };
        self.fly[last] = k;
        self.zc_ahead += rest;
        true
    }

    /// `take_tx` for a ring whose cells the device reads (`zc_ready`): a frame of one cell or of a
    /// run of cells whose headers are those of IPv4 with TCP or UDP is not copied: its first
    /// bytes (the headers) are in `out`, and its entries stay in TX until the device completes
    /// the frame (`zc_complete`), so the cells stay the consumer's to leave alone. Any other
    /// entry goes the way of `take_tx` once no frame of the device is waiting, and waits for it
    /// while one is (the order of the ring holds).
    pub fn take_tx_zc(&mut self, out: &mut [u8]) -> Tx {
        if !self.zc_ready() || self.is_broken() {
            return self.take_tx(out);
        }
        let at = self.tx_tail.wrapping_add(self.zc_ahead);
        if self.tx_head == at {
            return Tx::Empty;
        }
        let behind = |me: &mut ConsumerRing, out: &mut [u8]| {
            if me.zc_ahead > 0 || me.held > 0 {
                Tx::Empty
            } else {
                me.take_tx(out)
            }
        };
        let queued = self.tx_head.wrapping_sub(at);
        let entry = self.layout.tx_entry(at);
        let (word0, word1) = (self.mem.load(entry), self.mem.load(entry + 4));
        let e = sw::TxEntry {
            len: word0 as u16,
            flags: (word0 >> 16) as u16,
            spare: word1,
        };
        let len = usize::from(e.len);
        let plain = matches!(e.flags, sw::TX_FLAGS | sw::TX_SUM) && e.spare == 0 && len > 0;
        let big = len > CELL;
        let k = sw::cells(len);
        let run_ok = !big
            || big_flags(e.flags)
                && self.max_frame > CELL
                && len <= sw::BIG_FRAME_MAX
                && queued >= k
                && (self.layout.tx_run_fits(at, k) || cfg!(feature = "break-zc-cell-unchecked"))
                && (1..k).all(|i| {
                    let x = self.layout.tx_entry(at.wrapping_add(i));
                    self.mem.load(x) == 0 && self.mem.load(x + 4) == 0
                });
        if !plain || !run_ok || len > self.max_frame || out.len() < ZC_HEAD_MAX {
            return behind(self, out);
        }
        let cell = self.layout.tx_cell(at);
        let n = len.min(ZC_HEAD_MAX);
        self.mem.read(cell, &mut out[..n]);
        let Some(head) = zc_header_len(&out[..n], len) else {
            return behind(self, out);
        };
        if self.fly_len == ZC_FLY || k > 255 {
            return Tx::Empty;
        }
        let slot = (self.fly_head + self.fly_len) % ZC_FLY;
        (self.fly[slot], self.fly_done[slot], self.fly_dev[slot]) = (k as u8, false, true);
        self.devq[(self.devq_head + self.devq_len) % ZC_FLY] = slot as u8;
        self.devq_len += 1;
        self.fly_len += 1;
        if cfg!(feature = "break-zc-free-before-completion") {
            // The entries are free at once: the consumer may write the cells the device reads.
            self.tx_tail = self.tx_tail.wrapping_add(k);
        } else {
            self.zc_ahead += k;
        }
        Tx::Cells(ZcFrame {
            len,
            head,
            sum: e.flags == sw::TX_SUM,
            k,
            cell,
        })
    }

    /// The device's pieces of the body of `f`: the bytes after its headers, where the cells lie,
    /// pages next to each other in one piece. The number of pieces, 0 when the table does not
    /// cover the frame or `out` is short (the frame goes by the copy of the host).
    pub fn zc_body(&self, f: &ZcFrame, out: &mut [(u64, u16)]) -> usize {
        let Some(table) = self.zc else {
            return 0;
        };
        let (first, mut at, mut left) = (
            self.layout.tx_cells() / PAGE,
            f.cell + f.head,
            f.len - f.head,
        );
        let mut n = 0;
        while left > 0 {
            let Some(i) = (at / PAGE)
                .checked_sub(first)
                .filter(|&i| i < table.filled())
            else {
                return 0;
            };
            let take = left.min(PAGE - at % PAGE);
            let addr = table.addr(i) + (at % PAGE) as u64;
            match out[..n].last_mut() {
                Some((a, l)) if *a + u64::from(*l) == addr && usize::from(*l) + take <= 0xFFFF => {
                    *l += take as u16;
                }
                _ => {
                    if n == out.len() {
                        return 0;
                    }
                    out[n] = (addr, take as u16);
                    n += 1;
                }
            }
            at += take;
            left -= take;
        }
        n
    }

    /// The device completed the oldest frame it holds: its entries are free (once the frames
    /// before it are), and TX_TAIL moves past them at the next `publish`. False when the device
    /// held none.
    pub fn zc_complete(&mut self) -> bool {
        if self.devq_len == 0 {
            return false;
        }
        let slot = usize::from(self.devq[self.devq_head]);
        self.devq_head = (self.devq_head + 1) % ZC_FLY;
        self.devq_len -= 1;
        self.fly_done[slot] = true;
        self.zc_release();
        true
    }

    /// The frame taken last never goes to the device (the switch refused it, or turned it into
    /// the tables after it copied it out): its entries wait only for the frames before it.
    pub fn zc_finish_last(&mut self) {
        if self.fly_len == 0 {
            return;
        }
        let s = (self.fly_head + self.fly_len - 1) % ZC_FLY;
        self.devq_forget(s);
        (self.fly_done[s], self.fly_dev[s]) = (true, false);
        self.zc_release();
    }

    /// The frame taken last goes back as if never taken: the device took none of it and the
    /// entries are the consumer's still, for the next step.
    pub fn zc_untake_last(&mut self) {
        if self.fly_len == 0 {
            return;
        }
        let s = (self.fly_head + self.fly_len - 1) % ZC_FLY;
        self.devq_forget(s);
        self.zc_ahead -= u32::from(self.fly[s]);
        self.fly_len -= 1;
    }

    /// The bytes `from..from + out.len()` of the frame `f`, read from its cells.
    pub fn zc_read(&self, f: &ZcFrame, from: usize, out: &mut [u8]) {
        debug_assert!(from + out.len() <= f.len);
        self.mem.read(f.cell + from, out);
    }

    /// The frame in `slot`, the last taken, is not the device's: it leaves the queue of the
    /// device's frames, whose last it is when the device held it.
    fn devq_forget(&mut self, slot: usize) {
        if self.fly_dev[slot] && !self.fly_done[slot] && self.devq_len > 0 {
            self.devq_len -= 1;
        }
    }

    /// The entries of the frames at the head that are done are free.
    fn zc_release(&mut self) {
        while self.fly_len > 0 && self.fly_done[self.fly_head] {
            let k = u32::from(self.fly[self.fly_head]);
            self.fly_head = (self.fly_head + 1) % ZC_FLY;
            self.fly_len -= 1;
            self.tx_tail = self.tx_tail.wrapping_add(k);
            self.zc_ahead -= k;
        }
    }

    /// The device lost its frames (a reset of the pair): their entries are free at once.
    pub fn zc_reset(&mut self) {
        self.tx_tail = self.tx_tail.wrapping_add(self.zc_ahead);
        self.zc_ahead = 0;
        self.fly_len = 0;
        self.devq_len = 0;
    }

    /// The frames the device holds, apart from those that wait to be released behind them.
    pub fn zc_at_device(&self) -> usize {
        self.devq_len
    }

    /// The switch's indices and counters, for the consumer's eyes.
    pub fn publish(&self) {
        self.mem.store(sw::FILL_TAIL, self.fill_tail);
        self.mem.store(sw::TX_TAIL, self.tx_tail);
        self.mem.store(sw::COUNTERS, self.rx_full);
        self.mem.store(sw::COUNTERS + 4, self.refused);
    }

    /// Whether the TX index of this step's poll is ahead of the switch's.
    pub fn tx_waiting(&self) -> bool {
        !self.is_broken()
            && self.held == 0
            && self.tx_head != self.tx_tail.wrapping_add(self.zc_ahead)
    }

    /// Whether the consumer has put a frame in TX that the switch has not taken: a fresh read
    /// of `tx_head`, for the last look before the switch sleeps.
    pub fn tx_pending(&self) -> bool {
        !self.is_broken() && self.mem.load(sw::TX_HEAD) != self.tx_tail.wrapping_add(self.zc_ahead)
    }

    /// Whether the consumer sleeps. The sleep flags are a store-buffering pair: the switch
    /// writes DONE_HEAD and reads `consumer_idle`, the consumer writes `consumer_idle` and
    /// reads DONE_HEAD, and each needs a full barrier between its write and its read or both
    /// may read the old value and the wake is lost. The consumer side (`vnet_port_*`) does
    /// the same: `consumer_idle = 1`, full barrier, look at DONE again, then wait.
    pub fn consumer_idle(&self) -> bool {
        #[cfg(not(feature = "break-idle-no-fence"))]
        fence(Ordering::SeqCst);
        self.mem.load(sw::CONSUMER_IDLE) != 0
    }

    /// The switch's own flag; the full barrier follows the write, and the caller looks at
    /// its inputs again after it.
    pub fn set_switch_idle(&self, idle: bool) {
        self.set_switch_state(u32::from(idle));
    }

    /// The switch's flag as one of the values of `proto_net::switch` (`SWITCH_ASLEEP`,
    /// `SWITCH_POLLING`, or 0 for awake), with the same barrier.
    pub fn set_switch_state(&self, state: u32) {
        self.mem.store(sw::SWITCH_IDLE, state);
        fence(Ordering::SeqCst);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proto_net::switch::TxEntry;

    /// A ring object in host memory, with the consumer's moves.
    pub struct Rig {
        pub buf: Vec<u64>,
        pub layout: Layout,
    }

    impl Rig {
        pub fn new(layout: Layout) -> Rig {
            Rig {
                buf: vec![0; layout.total() / 8],
                layout,
            }
        }
        pub fn mem(&self) -> Mem {
            // SAFETY: the vector outlives the tests that use the Mem.
            unsafe { Mem::new(self.buf.as_ptr() as *mut u8, self.layout.total()) }
        }
        pub fn ring(&self) -> ConsumerRing {
            ConsumerRing::new(self.mem(), self.layout).expect("the rig is whole")
        }
        /// The consumer puts `cells` in FILL.
        pub fn fill(&self, cells: &[u32]) {
            let m = self.mem();
            let mut head = m.load(sw::FILL_HEAD);
            for &c in cells {
                m.store(self.layout.fill_entry(head), c);
                head = head.wrapping_add(1);
            }
            m.store(sw::FILL_HEAD, head);
        }
        pub fn send(&self, frame: &[u8], flags: u16) {
            let m = self.mem();
            let head = m.load(sw::TX_HEAD);
            m.write(self.layout.tx_cell(head), frame);
            let e = TxEntry {
                len: frame.len() as u16,
                flags,
                spare: 0,
            };
            m.write(self.layout.tx_entry(head), &e.to_bytes());
            m.store(sw::TX_HEAD, head.wrapping_add(1));
        }
        /// A frame longer than a cell as the consumer of a large-frame interface writes it: the
        /// first entry with the length, then `cells(len) - 1` entries of zeros, the bytes in the
        /// cells in a row, one `tx_head` store.
        pub fn send_big(&self, frame: &[u8]) {
            self.send_big_flagged(frame, sw::TX_FLAGS);
        }
        /// `send_big` with the flags of the first entry (`TX_SUM`: the device sums the segment).
        pub fn send_big_flagged(&self, frame: &[u8], flags: u16) {
            let m = self.mem();
            let head = m.load(sw::TX_HEAD);
            let k = sw::cells(frame.len());
            let first = TxEntry {
                len: frame.len() as u16,
                flags,
                spare: 0,
            };
            m.write(self.layout.tx_entry(head), &first.to_bytes());
            for i in 1..k {
                m.write(self.layout.tx_entry(head.wrapping_add(i)), &[0; 8]);
            }
            m.write(self.layout.tx_cell(head), frame);
            m.store(sw::TX_HEAD, head.wrapping_add(k));
        }
        pub fn done(&self, i: u32) -> (sw::Done, Vec<u8>) {
            let mut raw = [0; 8];
            self.mem().read(self.layout.done_entry(i), &mut raw);
            let d = sw::Done::from_bytes(raw);
            let mut f = vec![0; usize::from(d.len)];
            self.mem()
                .read(self.layout.rx_cell(u32::from(d.cell)), &mut f);
            (d, f)
        }
    }

    #[test]
    fn a_frame_goes_into_a_filled_cell_and_is_told_in_done() {
        let rig = Rig::new(Layout::DEFAULT);
        let mut ring = rig.ring();
        assert!(!ring.deliver(b"x", 0), "no cell yet");
        assert_eq!(ring.rx_full, 1);
        rig.fill(&[7, 9]);
        assert_eq!(ring.poll(), Poll::Live);
        assert_eq!(ring.fill_avail(), 2);
        assert!(ring.deliver(b"hello", sw::DONE_ARP_COPY));
        let (d, f) = rig.done(0);
        assert_eq!((d.cell, d.len, d.flags), (7, 5, 1));
        assert_eq!(f, b"hello");
        assert_eq!(rig.mem().load(sw::DONE_HEAD), 1);
        ring.publish();
        assert_eq!(rig.mem().load(sw::FILL_TAIL), 1);
        assert_eq!(rig.mem().load(sw::COUNTERS), 1);
    }

    #[test]
    fn a_full_done_drops_the_frame_and_keeps_the_cell() {
        let rig = Rig::new(Layout::new(256, 64).unwrap());
        let mut ring = rig.ring();
        rig.fill(&(0..256).collect::<Vec<_>>());
        ring.poll();
        for _ in 0..256 {
            assert!(ring.deliver(b"a", 0));
        }
        rig.fill(&[200]);
        ring.poll();
        assert!(!ring.deliver(b"a", 0));
        assert_eq!(ring.fill_avail(), 1, "the cell stays in FILL");
        rig.mem().store(sw::DONE_TAIL, 1);
        ring.poll();
        assert!(ring.deliver(b"a", 0));
    }

    #[test]
    fn a_rewound_index_takes_nothing_twice_and_the_break_is_told_once() {
        let rig = Rig::new(Layout::DEFAULT);
        let mut ring = rig.ring();
        rig.fill(&[1, 2, 3]);
        ring.poll();
        assert!(ring.deliver(b"a", 0) && ring.deliver(b"b", 0));
        rig.mem().store(sw::FILL_HEAD, 0);
        assert_eq!(ring.poll(), Poll::Broke(Violation::Fill));
        assert_eq!(ring.poll(), Poll::Broken);
        assert!(!ring.deliver(b"c", 0));
        assert_eq!(ring.fill_avail(), 0);
        assert_eq!(
            rig.mem().load(sw::DONE_HEAD),
            2,
            "nothing taken after the break"
        );
    }

    #[test]
    fn each_rule_of_the_indices_breaks_the_ring() {
        let l = Layout::new(256, 64).unwrap();
        for (line, value, v) in [
            (sw::FILL_HEAD, 257, Violation::Fill),
            (sw::TX_HEAD, 65, Violation::Tx),
            (sw::DONE_TAIL, 1, Violation::Done),
        ] {
            let rig = Rig::new(l);
            let mut ring = rig.ring();
            rig.mem().store(line, value);
            assert_eq!(ring.poll(), Poll::Broke(v));
        }
        let rig = Rig::new(l);
        let mut ring = rig.ring();
        rig.fill(&[l.rx_slots]);
        ring.poll();
        assert!(!ring.deliver(b"a", 0));
        assert_eq!(ring.poll(), Poll::Broke(Violation::Cell));
        let edge = Rig::new(l);
        let mut ring = edge.ring();
        edge.mem().store(sw::FILL_HEAD, 256);
        assert_eq!(ring.poll(), Poll::Live, "exactly rx_slots is allowed");
    }

    #[test]
    fn indices_wrap_past_u32() {
        let rig = Rig::new(Layout::DEFAULT);
        let mut ring = rig.ring();
        ring.fill_tail = u32::MAX - 1;
        rig.mem().store(sw::FILL_HEAD, u32::MAX - 1);
        rig.fill(&[4, 5, 6]);
        assert_eq!(ring.poll(), Poll::Live);
        assert_eq!(ring.fill_avail(), 3);
        for _ in 0..3 {
            assert!(ring.take_fill().is_some());
        }
        assert_eq!(ring.fill_tail, 1);
    }

    #[test]
    fn tx_frames_come_out_in_order_and_odd_entries_are_refused() {
        let rig = Rig::new(Layout::DEFAULT);
        let mut ring = rig.ring();
        let mut out = [0; CELL];
        assert_eq!(ring.take_tx(&mut out), Tx::Empty);
        rig.send(b"one", 0);
        rig.send(b"two", 2);
        rig.send(b"three", 0);
        rig.send(b"four", sw::TX_SUM);
        ring.poll();
        assert_eq!(ring.take_tx(&mut out), Tx::Frame(3));
        assert_eq!(&out[..3], b"one");
        assert_eq!(ring.take_tx(&mut out), Tx::Refused);
        assert_eq!(ring.take_tx(&mut out), Tx::Frame(5));
        assert_eq!(ring.take_tx(&mut out), Tx::Sum(4));
        assert_eq!(&out[..4], b"four");
        assert_eq!(ring.take_tx(&mut out), Tx::Empty);
    }

    /// An entry of TX as a hostile consumer writes it: any length, flags and spare.
    fn raw_tx(rig: &Rig, len: u16, flags: u16, spare: u32) {
        let m = rig.mem();
        let head = m.load(sw::TX_HEAD);
        let e = TxEntry { len, flags, spare };
        m.write(rig.layout.tx_entry(head), &e.to_bytes());
        m.store(sw::TX_HEAD, head.wrapping_add(1));
    }

    #[test]
    fn tx_entries_with_odd_lengths_spares_and_flags_are_taken_or_refused_by_the_rules() {
        let rig = Rig::new(Layout::new(256, 64).unwrap());
        let mut ring = rig.ring();
        let mut out = [0; CELL];
        for (len, flags, spare, taken) in [
            (1514, 0, 0, true),
            (1515, 0, 0, true),
            (2047, 0, 0, true),
            (2048, 0, 0, true),
            (2049, 0, 0, false),
            (u16::MAX, 0, 0, false),
            (100, 0, 1, false),
            (100, 0, u32::MAX, false),
            (100, 1, 0, true),
            (2048, 1, 0, true),
            (2049, 1, 0, false),
            (100, 1, 7, false),
            (100, 2, 0, false),
            (100, 5, 0, false),
            (100, 3, 0, false),
            (100, 0x100, 0, false),
            (100, 0x101, 0, false),
            (100, 0x104, 0, false),
            (0, 0, 0, true),
            (100, 4, 0, true),
            (2048, 4, 0, true),
            (2049, 4, 0, false),
            (100, 4, 7, false),
        ] {
            raw_tx(&rig, len, flags, spare);
            ring.poll();
            let want = if !taken {
                Tx::Refused
            } else if flags == sw::TX_LOOP {
                Tx::Loop(usize::from(len))
            } else if flags == sw::TX_SUM {
                Tx::Sum(usize::from(len))
            } else {
                Tx::Frame(usize::from(len))
            };
            assert_eq!(ring.take_tx(&mut out), want, "{len} {flags} {spare}");
        }
        assert_eq!(ring.poll(), Poll::Live);
        assert_eq!(ring.take_tx(&mut out), Tx::Empty);
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|j| (j * 7 % 251) as u8).collect()
    }

    #[test]
    fn a_large_frame_of_the_consumer_comes_out_whole_at_the_limit_and_not_one_byte_over() {
        let rig = Rig::new(Layout::new(256, 64).unwrap());
        let mut ring = rig.ring();
        ring.set_max_frame(sw::BIG_FRAME_MAX);
        let mut out = [0u8; sw::BIG_FRAME_MAX];
        for len in [2049, 4096, 4097, 8192, sw::BIG_FRAME_MAX] {
            let f = pattern(len);
            rig.send_big(&f);
            ring.poll();
            assert_eq!(ring.take_tx(&mut out), Tx::Frame(len), "{len}");
            assert_eq!(&out[..len], &f[..], "{len}");
            ring.publish();
            assert_eq!(
                rig.mem().load(sw::TX_TAIL),
                rig.mem().load(sw::TX_HEAD),
                "the entries of the run are free"
            );
        }
        // One byte over the longest frame of the wire is no frame: the run is a lie.
        let over = pattern(sw::BIG_FRAME_MAX + 1);
        rig.send_big(&over[..sw::BIG_FRAME_MAX]);
        let m = rig.mem();
        let at = rig.layout.tx_entry(m.load(sw::TX_HEAD) - sw::BIG_CELLS_MAX);
        m.write(
            at,
            &TxEntry {
                len: (sw::BIG_FRAME_MAX + 1) as u16,
                flags: 0,
                spare: 0,
            }
            .to_bytes(),
        );
        ring.poll();
        assert_eq!(ring.take_tx(&mut out), Tx::Empty);
        assert_eq!(ring.poll(), Poll::Broke(Violation::Tx));
    }

    #[test]
    fn a_large_frame_over_the_interfaces_own_limit_is_refused_and_its_entries_are_free() {
        let rig = Rig::new(Layout::new(256, 64).unwrap());
        let mut ring = rig.ring();
        ring.set_max_frame(4000 + 14);
        let mut out = [0u8; sw::BIG_FRAME_MAX];
        rig.send_big(&pattern(4014));
        rig.send_big(&pattern(4015));
        rig.send(b"after", 0);
        ring.poll();
        assert_eq!(ring.take_tx(&mut out), Tx::Frame(4014));
        assert_eq!(ring.take_tx(&mut out), Tx::Refused);
        assert_eq!(
            ring.take_tx(&mut out),
            Tx::Frame(5),
            "the entry after the refused run is the next frame"
        );
        assert_eq!(ring.poll(), Poll::Live);
        // The ring of an interface that has no large frames refuses the length as it always did.
        let rig = Rig::new(Layout::new(256, 64).unwrap());
        let mut ring = rig.ring();
        rig.send(&pattern(2049), 0);
        ring.poll();
        assert_eq!(ring.take_tx(&mut out), Tx::Refused);
        assert_eq!(ring.poll(), Poll::Live);
    }

    #[test]
    fn a_run_of_a_large_frame_that_is_not_a_run_breaks_the_ring() {
        let l = Layout::new(256, 64).unwrap();
        let mut out = [0u8; sw::BIG_FRAME_MAX];
        // Fewer entries than the length needs, a continuation that is not zero, a spare, a run
        // over the end of the array.
        for case in 0..4 {
            let rig = Rig::new(l);
            let mut ring = rig.ring();
            ring.set_max_frame(sw::BIG_FRAME_MAX);
            let m = rig.mem();
            let mut head = 0;
            if case == 3 {
                // 62 single entries go first, so that the run starts at entry 62 of 64.
                for _ in 0..62 {
                    rig.send(b"x", 0);
                }
                ring.poll();
                for _ in 0..62 {
                    assert_eq!(ring.take_tx(&mut out), Tx::Frame(1));
                }
                head = 62;
            }
            let first = TxEntry {
                len: 9000,
                flags: 0,
                spare: u32::from(case == 2),
            };
            m.write(l.tx_entry(head), &first.to_bytes());
            let k = if case == 0 { 3 } else { 5 };
            for i in 1..k {
                let rest = if case == 1 && i == 2 {
                    [1, 0, 0, 0, 0, 0, 0, 0]
                } else {
                    [0; 8]
                };
                m.write(l.tx_entry(head + i), &rest);
            }
            m.store(sw::TX_HEAD, head + k);
            ring.poll();
            assert_eq!(ring.take_tx(&mut out), Tx::Empty, "case {case}");
            assert_eq!(ring.poll(), Poll::Broke(Violation::Tx), "case {case}");
        }
    }

    #[test]
    fn a_large_frame_for_the_consumer_goes_into_a_chain_of_cells_and_comes_whole_or_not_at_all() {
        let rig = Rig::new(Layout::new(256, 64).unwrap());
        let mut ring = rig.ring();
        ring.set_max_frame(sw::BIG_FRAME_MAX);
        // Cells in no order; four are too few for a frame of five.
        rig.fill(&[9, 3, 200, 17]);
        ring.poll();
        let f = pattern(sw::BIG_FRAME_MAX);
        assert!(!ring.deliver(&f, sw::DONE_SUM_OK));
        assert_eq!(ring.rx_full, 1);
        assert_eq!(rig.mem().load(sw::DONE_HEAD), 0, "nothing was published");
        assert_eq!(ring.fill_avail(), 4, "no cell was taken");
        rig.fill(&[5, 6]);
        ring.poll();
        assert!(ring.deliver(&f, sw::DONE_SUM_OK));
        assert_eq!(rig.mem().load(sw::DONE_HEAD), 5, "one move for the chain");
        let mut got = Vec::new();
        let cells = [9, 3, 200, 17, 5];
        for k in 0..5u32 {
            let (d, bytes) = rig.done(k);
            assert_eq!(u32::from(d.cell), cells[k as usize]);
            let more = if k < 4 { sw::DONE_MORE } else { 0 };
            assert_eq!(d.flags, sw::DONE_SUM_OK | more, "entry {k}");
            assert_eq!(usize::from(d.len), if k < 4 { CELL } else { 823 });
            got.extend(bytes);
        }
        assert_eq!(got, f);
        // A frame of two cells, then one of a cell and a byte, with the one cell left.
        rig.mem().store(sw::DONE_TAIL, 5);
        rig.fill(&[11, 12, 13]);
        ring.poll();
        assert!(ring.deliver(&pattern(2049), 0));
        let (a, _) = rig.done(5);
        let (b, _) = rig.done(6);
        assert_eq!((a.len, a.flags), (2048, sw::DONE_MORE));
        assert_eq!((b.len, b.flags), (1, 0));
        assert!(
            !ring.deliver(&pattern(4097), 0),
            "two cells are left for three"
        );
        assert_eq!(ring.fill_avail(), 2);
    }

    #[test]
    fn a_frame_longer_than_the_interface_is_dropped_by_the_ring_and_one_at_the_limit_is_not() {
        let rig = Rig::new(Layout::new(256, 64).unwrap());
        let mut ring = rig.ring();
        rig.fill(&(0..32).collect::<Vec<_>>());
        ring.poll();
        // An interface of 1 500: a frame of 1 515 does not go in, one of 1 514 does.
        assert!(!ring.deliver(&pattern(1515), 0));
        assert_eq!(ring.rx_long, 1);
        assert!(ring.deliver(&pattern(1514), 0));
        ring.set_max_frame(sw::BIG_FRAME_MAX);
        assert!(ring.deliver(&pattern(sw::BIG_FRAME_MAX), 0));
        assert!(!ring.deliver(&pattern(sw::BIG_FRAME_MAX + 1), 0));
        assert_eq!(ring.rx_long, 2);
        // The limit is held to the wire's: no interface takes more than the jumbo frame.
        ring.set_max_frame(60_000);
        assert_eq!(ring.max_frame(), sw::BIG_FRAME_MAX);
    }

    /// A frame of the segmentation offload as the consumer writes it: the first entry with the
    /// length and the MSS, then `cells(len) - 1` entries of zeros, one `tx_head` store.
    fn tso_entries(rig: &Rig, len: u16, mss: u32) {
        let m = rig.mem();
        let head = m.load(sw::TX_HEAD);
        let k = sw::cells(usize::from(len));
        let first = TxEntry {
            len,
            flags: sw::TX_SUM | sw::TX_TSO,
            spare: mss,
        };
        m.write(rig.layout.tx_entry(head), &first.to_bytes());
        for i in 1..k {
            m.write(rig.layout.tx_entry(head.wrapping_add(i)), &[0; 8]);
        }
        m.store(sw::TX_HEAD, head.wrapping_add(k));
        // The cells hold a pattern the reads can be told by.
        let room = rig.layout.total() - rig.layout.tx_cell(head);
        for j in 0..usize::from(len).min(room) {
            m.write(rig.layout.tx_cell(head) + j, &[(j % 251) as u8]);
        }
    }

    #[test]
    fn a_frame_of_the_offload_comes_with_its_headers_and_holds_its_entries_until_done() {
        let l = Layout::new(256, 64).unwrap();
        let rig = Rig::new(l);
        let mut ring = rig.ring();
        let mut out = [0; CELL];
        tso_entries(&rig, 10_300, 1448);
        rig.send(b"after", 0);
        assert_eq!(ring.poll(), Poll::Live);
        assert_eq!(
            ring.take_tx(&mut out),
            Tx::Tso {
                len: 10_300,
                mss: 1448
            }
        );
        let want: Vec<u8> = (0..sw::TSO_HEAD_MAX).map(|j| (j % 251) as u8).collect();
        assert_eq!(
            &out[..sw::TSO_HEAD_MAX],
            &want[..],
            "the headers are copied"
        );
        // Nothing else is taken while it is held, and the room is not given back.
        assert_eq!(ring.take_tx(&mut out), Tx::Empty);
        assert!(!ring.tx_waiting());
        ring.publish();
        assert_eq!(rig.mem().load(sw::TX_TAIL), 0);
        // The data is read from the cells, past the headers, at any offset.
        let mut part = [0u8; 300];
        ring.tso_read(4_000, &mut part);
        let want: Vec<u8> = (4_000..4_300).map(|j| (j % 251) as u8).collect();
        assert_eq!(&part[..], &want[..]);
        ring.tso_done();
        ring.publish();
        assert_eq!(rig.mem().load(sw::TX_TAIL), 6);
        assert_eq!(
            ring.take_tx(&mut out),
            Tx::Frame(5),
            "the next entry follows the run"
        );
        assert_eq!(&out[..5], b"after");
    }

    #[test]
    fn a_frame_of_the_offload_shorter_than_a_cell_takes_one_entry_and_a_short_one_is_whole() {
        let rig = Rig::new(Layout::new(256, 64).unwrap());
        let mut ring = rig.ring();
        let mut out = [0; CELL];
        tso_entries(&rig, 2_000, 1448);
        tso_entries(&rig, 60, 1448);
        ring.poll();
        assert_eq!(
            ring.take_tx(&mut out),
            Tx::Tso {
                len: 2_000,
                mss: 1448
            }
        );
        ring.tso_done();
        // A frame under the headers' minimum is refused: its entry is free.
        assert_eq!(ring.take_tx(&mut out), Tx::Tso { len: 60, mss: 1448 });
        ring.tso_done();
        let rig = Rig::new(Layout::new(256, 64).unwrap());
        let mut ring = rig.ring();
        tso_entries(&rig, 53, 1448);
        ring.poll();
        assert_eq!(ring.take_tx(&mut out), Tx::Refused);
        assert_eq!(ring.poll(), Poll::Live, "a short frame breaks nothing");
    }

    #[test]
    fn an_mss_out_of_range_refuses_the_frame_and_frees_its_entries() {
        for mss in [0, 1, 215, 1461, 9_000, u32::MAX] {
            let rig = Rig::new(Layout::new(256, 64).unwrap());
            let mut ring = rig.ring();
            let mut out = [0; CELL];
            tso_entries(&rig, 5_000, mss);
            rig.send(b"next", 0);
            ring.poll();
            assert_eq!(ring.take_tx(&mut out), Tx::Refused, "{mss}");
            assert_eq!(
                ring.take_tx(&mut out),
                Tx::Frame(4),
                "three entries freed: {mss}"
            );
        }
        for mss in [216, 524, 1460] {
            let rig = Rig::new(Layout::new(256, 64).unwrap());
            let mut ring = rig.ring();
            let mut out = [0; CELL];
            tso_entries(&rig, 5_000, mss);
            ring.poll();
            assert!(matches!(ring.take_tx(&mut out), Tx::Tso { .. }), "{mss}");
        }
    }

    #[test]
    fn the_shape_of_a_run_of_the_offload_breaks_the_ring() {
        let l = Layout::new(256, 64).unwrap();
        let mut out = [0; CELL];
        // A length past the offload's bound.
        for len in [sw::TSO_FRAME_MAX as u16 + 1, 20_000, u16::MAX] {
            let rig = Rig::new(l);
            let mut ring = rig.ring();
            raw_tx(&rig, len, sw::TX_SUM | sw::TX_TSO, 1448);
            ring.poll();
            assert_eq!(ring.take_tx(&mut out), Tx::Empty);
            assert_eq!(ring.poll(), Poll::Broke(Violation::Tx), "{len}");
        }
        // Fewer entries published than the length takes (the rest of the run is not there).
        let rig = Rig::new(l);
        let mut ring = rig.ring();
        raw_tx(&rig, 10_000, sw::TX_SUM | sw::TX_TSO, 1448);
        ring.poll();
        assert_eq!(ring.take_tx(&mut out), Tx::Empty);
        assert_eq!(ring.poll(), Poll::Broke(Violation::Tx));
        // A continuation that is not zero: any of its three fields.
        for (len, flags, spare) in [(1u16, 0u16, 0u32), (0, 1, 0), (0, 0, 1), (0, sw::TX_PAD, 0)] {
            let rig = Rig::new(l);
            let mut ring = rig.ring();
            tso_entries(&rig, 5_000, 1448);
            let at = l.tx_entry(2);
            rig.mem()
                .write(at, &TxEntry { len, flags, spare }.to_bytes());
            ring.poll();
            assert_eq!(ring.take_tx(&mut out), Tx::Empty);
            assert_eq!(
                ring.poll(),
                Poll::Broke(Violation::Tx),
                "{len} {flags} {spare}"
            );
        }
        // A run over the end of the array without a pad in front.
        let rig = Rig::new(l);
        let mut ring = rig.ring();
        for _ in 0..62 {
            rig.send(b"x", 0);
        }
        ring.poll();
        for _ in 0..62 {
            assert_eq!(ring.take_tx(&mut out), Tx::Frame(1));
        }
        tso_entries(&rig, 5_000, 1448);
        ring.poll();
        assert_eq!(ring.take_tx(&mut out), Tx::Empty);
        assert_eq!(ring.poll(), Poll::Broke(Violation::Tx));
    }

    #[test]
    fn a_queued_pad_requires_the_exact_published_run_and_releases_in_order() {
        let rig = Rig::new(Layout::new(256, 64).unwrap());
        let mut ring = rig.ring();
        let m = rig.mem();
        ring.tx_tail = u32::MAX - 4;
        ring.fly_len = 1;
        ring.fly[0] = 3;
        ring.zc_ahead = 3;
        let pad = rig.layout.tx_entry(u32::MAX - 1);
        let flag = u32::from(sw::TX_PAD) << 16;
        for (word, spare, head) in [
            (flag + 1, 2, 0),
            (flag, 1, 0),
            (flag, 2, u32::MAX),
            (0, 2, 0),
        ] {
            m.store(pad, word);
            m.store(pad + 4, spare);
            m.store(sw::TX_HEAD, head);
            assert_eq!(ring.poll(), Poll::Live);
            assert!(!ring.queue_pad());
            assert_eq!(ring.zc_ahead, 3);
        }
        m.store(pad, flag);
        assert!(ring.queue_pad());
        assert!(!ring.tx_pending());
        assert_eq!(ring.tx_tail, u32::MAX - 4);
        ring.zc_finish_last();
        assert_eq!((ring.tx_tail, ring.zc_ahead), (0, 0));
    }

    #[test]
    fn a_pad_skips_the_rest_of_the_array_and_the_frame_starts_at_its_first_cell() {
        let l = Layout::new(256, 64).unwrap();
        let rig = Rig::new(l);
        let mut ring = rig.ring();
        let mut out = [0; CELL];
        for _ in 0..61 {
            rig.send(b"x", 0);
        }
        ring.poll();
        for _ in 0..61 {
            assert_eq!(ring.take_tx(&mut out), Tx::Frame(1));
        }
        // Entries 61 to 63 are skipped by a pad at 61; the frame of three cells is at 64 (cell 0).
        raw_tx(&rig, 0, sw::TX_PAD, 3);
        let m = rig.mem();
        m.store(sw::TX_HEAD, 64);
        tso_entries(&rig, 5_000, 1448);
        ring.poll();
        assert_eq!(
            ring.take_tx(&mut out),
            Tx::Tso {
                len: 5_000,
                mss: 1448
            }
        );
        assert_eq!(out[0], 0);
        assert_eq!(ring.poll(), Poll::Live);
        let mut part = [0u8; 4];
        ring.tso_read(2_048, &mut part);
        assert_eq!(
            part,
            [
                (2048 % 251) as u8,
                (2049 % 251) as u8,
                (2050 % 251) as u8,
                (2051 % 251) as u8
            ]
        );
        ring.tso_done();
        ring.publish();
        assert_eq!(
            rig.mem().load(sw::TX_TAIL),
            67,
            "the pad's 3 and the frame's 3 are free"
        );
    }

    #[test]
    fn a_pad_that_is_not_the_rest_of_the_array_breaks_the_ring() {
        let l = Layout::new(256, 64).unwrap();
        let mut out = [0; CELL];
        // At index 56: the rest of the array is 8 entries.
        for (len, spare, queued, broke) in [
            (0u16, 8u32, 8u32, false),
            (0, 7, 8, true),
            (0, 9, 9, true),
            (1, 8, 8, true),
            (0, 8, 7, true),
        ] {
            let rig = Rig::new(l);
            let mut ring = rig.ring();
            for _ in 0..56 {
                rig.send(b"x", 0);
            }
            ring.poll();
            for _ in 0..56 {
                ring.take_tx(&mut out);
            }
            let m = rig.mem();
            m.write(
                l.tx_entry(56),
                &TxEntry {
                    len,
                    flags: sw::TX_PAD,
                    spare,
                }
                .to_bytes(),
            );
            m.store(sw::TX_HEAD, 56 + queued);
            ring.poll();
            let first = ring.take_tx(&mut out);
            if broke {
                assert_eq!(first, Tx::Empty, "{len} {spare} {queued}");
                assert_eq!(ring.poll(), Poll::Broke(Violation::Tx));
            } else {
                assert_eq!(first, Tx::Empty);
                assert_eq!(
                    ring.poll(),
                    Poll::Live,
                    "a pad of the rest, and no entry after it"
                );
            }
        }
        // A pad of nine or more cannot be: no frame is longer than nine cells.
        let big = Layout::new(256, 64).unwrap();
        let rig = Rig::new(big);
        let mut ring = rig.ring();
        for _ in 0..50 {
            rig.send(b"x", 0);
        }
        ring.poll();
        for _ in 0..50 {
            ring.take_tx(&mut out);
        }
        rig.mem().write(
            big.tx_entry(50),
            &TxEntry {
                len: 0,
                flags: sw::TX_PAD,
                spare: 14,
            }
            .to_bytes(),
        );
        rig.mem().store(sw::TX_HEAD, 64);
        ring.poll();
        assert_eq!(ring.take_tx(&mut out), Tx::Empty);
        assert_eq!(ring.poll(), Poll::Broke(Violation::Tx));
    }

    #[test]
    fn a_tx_head_behind_the_tail_and_a_done_tail_ahead_of_the_head_break_the_ring() {
        let l = Layout::new(256, 64).unwrap();
        let rig = Rig::new(l);
        let mut ring = rig.ring();
        let mut out = [0; CELL];
        for _ in 0..5 {
            rig.send(b"x", 0);
        }
        ring.poll();
        while ring.take_tx(&mut out) != Tx::Empty {}
        rig.mem().store(sw::TX_HEAD, 2);
        assert_eq!(ring.poll(), Poll::Broke(Violation::Tx));
        assert_eq!(ring.take_tx(&mut out), Tx::Empty, "nothing after the break");
        for (done_tail, live) in [(0, true), (1, true), (2, false), (3, false), (1000, false)] {
            let rig = Rig::new(l);
            let mut ring = rig.ring();
            rig.fill(&[1, 2]);
            ring.poll();
            ring.deliver(b"a", 0);
            rig.mem().store(sw::DONE_TAIL, done_tail);
            let want = if live {
                Poll::Live
            } else {
                Poll::Broke(Violation::Done)
            };
            assert_eq!(ring.poll(), want, "{done_tail}");
        }
    }

    #[test]
    fn a_sleeping_consumer_is_never_missed_with_the_barriers_of_both_sides() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicU32, Ordering as O};
        use std::time::{Duration, Instant};
        const N: u32 = 1_000_000;
        let rig = Rig::new(Layout::DEFAULT);
        let (mem, ring) = (rig.mem(), rig.ring());
        let wake = Arc::new(AtomicBool::new(false));
        let acked = Arc::new(AtomicU32::new(0));
        let (w2, a2) = (wake.clone(), acked.clone());
        let consumer = std::thread::spawn(move || {
            for i in 1..=N {
                loop {
                    if mem.load(sw::DONE_HEAD) >= i {
                        break;
                    }
                    mem.store(sw::CONSUMER_IDLE, 1);
                    fence(Ordering::SeqCst);
                    if mem.load(sw::DONE_HEAD) >= i {
                        mem.store(sw::CONSUMER_IDLE, 0);
                        break;
                    }
                    let began = Instant::now();
                    while !w2.swap(false, O::AcqRel) {
                        if began.elapsed() > Duration::from_secs(5) {
                            return false;
                        }
                        std::hint::spin_loop();
                    }
                    mem.store(sw::CONSUMER_IDLE, 0);
                }
                a2.store(i, O::Release);
            }
            true
        });
        for i in 1..=N {
            while acked.load(O::Acquire) < i - 1 {
                std::hint::spin_loop();
                if consumer.is_finished() {
                    assert!(consumer.join().unwrap(), "a wake was lost");
                    return;
                }
            }
            mem.store(sw::DONE_HEAD, i);
            if ring.consumer_idle() {
                wake.store(true, O::Release);
            }
        }
        assert!(consumer.join().unwrap(), "a wake was lost");
    }
}
