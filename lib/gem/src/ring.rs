// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The two rings of the controller (one queue each way, 256 descriptors of 16 bytes: the address
//! of the buffer in two words, the status in one) and the cache maintenance of the buffers they
//! point at.
//!
//! The rings lie in memory mapped without caching: a descriptor needs barriers and no cache
//! maintenance. The buffers lie in cached memory and the controller is not coherent with the
//! caches, so the order of every hand-over is:
//!
//! - sending: the program writes the frame, `clean` writes the lines back to memory, then the
//!   address words of the descriptor are written, a barrier, and last the status word that
//!   clears the descriptor's USED bit and so gives it to the controller;
//! - receiving, to the controller: `clean_invalidate` of the whole buffer (a dirty line of the
//!   program's must not go back over a frame, and no line of the old contents may stay), then the
//!   high address word and the status, a barrier, and last the low address word, whose bit 0 is
//!   the ownership;
//! - receiving, from the controller: the ownership bit is read first, a barrier, then the status;
//!   `clean_invalidate` of the buffer follows before the program reads the frame, since lines may
//!   have been loaded while the controller owned the buffer.
//!
//! The program never writes a buffer while the controller owns it. The frame lies `HDR_LEN`
//! bytes into its buffer (the layout of the network service's buffers).

use crate::regs::*;

pub const SLOTS: usize = 256;
pub const DESC_BYTES: usize = 16;
/// Where each ring lies in the object of the rings (uncached, 16 KiB), and the dummy descriptor of
/// the queues that stay unused (the controller reads one for each queue it has beyond the first).
pub const TX_AT: usize = 0;
pub const TX_DUMMY_AT: usize = TX_AT + SLOTS * DESC_BYTES;
pub const RX_AT: usize = 8192;
pub const RX_DUMMY_AT: usize = RX_AT + SLOTS * DESC_BYTES;
pub const OBJECT_BYTES: usize = 16384;

pub const BUFFER_LEN: usize = 2048;
pub const HDR_LEN: usize = 12;
/// The room the controller has for a frame in a buffer, in units of 64 bytes (`DMACR`), and in
/// bytes: a frame of 1514 bytes (1518 with the checksum, which the controller removes) fits.
pub const RX_UNITS: u32 = 24;
pub const RX_BYTES: usize = RX_UNITS as usize * 64;
const _: () = assert!(HDR_LEN + RX_BYTES <= BUFFER_LEN);
/// The longest frame of sending (Ethernet header and 1500 bytes).
pub const TX_MAX: usize = 1514;

/// What the rings touch: the words of the rings, the barriers and the caches over the buffers.
pub trait Mem {
    /// The word at byte `at` of the object of the rings.
    fn read(&mut self, at: usize) -> u32;
    fn write(&mut self, at: usize, value: u32);
    /// Orders the stores before it ahead of the stores after it, as the controller sees them.
    fn wmb(&mut self);
    /// Orders a load of a status before the loads that follow it.
    fn rmb(&mut self);
    /// Writes back the lines over bytes `from..from + len` of buffer `n`.
    fn clean(&mut self, n: u16, from: usize, len: usize);
    /// Writes back and drops the lines over bytes `from..from + len` of buffer `n`.
    fn clean_invalidate(&mut self, n: u16, from: usize, len: usize);
}

/// The addresses the controller uses: the object of the rings and the object of the buffers
/// (buffer `n` at `net + n * BUFFER_LEN`), as the bridge's inbound window maps them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub ring: u64,
    pub net: u64,
}

impl Layout {
    /// The address of the frame in buffer `n`.
    pub fn frame(&self, n: u16) -> u64 {
        self.net + n as u64 * BUFFER_LEN as u64 + HDR_LEN as u64
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The two rings and their dummies must share the high 32 bits of their address.
    RingsCross4G,
    /// A ring address that the controller cannot hold (the low two bits).
    Misaligned,
}

/// A frame the controller received into buffer `n`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rx {
    pub n: u16,
    /// The bytes of the frame, from `HDR_LEN` of the buffer, without the checksum.
    pub len: usize,
    /// One whole frame, in one buffer, with a good checksum.
    pub ok: bool,
}

/// A frame of sending the controller is done with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tx {
    pub n: u16,
    /// Sent: no retry limit, late collision or corrupt-frame bit.
    pub ok: bool,
}

/// The proof that the rings are complete: every descriptor is written and every receive slot is
/// given to the controller. The registers that enable receiving and sending ask for it.
#[derive(Clone, Copy, Debug)]
pub struct Complete(());

pub struct Rings {
    layout: Layout,
    rx_prod: u32,
    rx_cons: u32,
    tx_prod: u32,
    tx_cons: u32,
    rx_buf: [u16; SLOTS],
    tx_buf: [u16; SLOTS],
}

fn slot(count: u32) -> usize {
    count as usize % SLOTS
}

impl Rings {
    pub fn new(layout: Layout) -> Result<Rings, Error> {
        let top = layout.ring + OBJECT_BYTES as u64 - 1;
        if layout.ring >> 32 != top >> 32 {
            return Err(Error::RingsCross4G);
        }
        if !layout.ring.is_multiple_of(16) || !layout.net.is_multiple_of(4) {
            return Err(Error::Misaligned);
        }
        Ok(Rings {
            layout,
            rx_prod: 0,
            rx_cons: 0,
            tx_prod: 0,
            tx_cons: 0,
            rx_buf: [0; SLOTS],
            tx_buf: [0; SLOTS],
        })
    }

    pub fn layout(&self) -> Layout {
        self.layout
    }

    /// Writes every descriptor: the sending ring and its dummy owned by the program (USED), the
    /// receiving ring and its dummy owned by the program too (USED), the last of each with WRAP.
    /// The receive slots are given to the controller afterwards, one by one (`rx_give`).
    pub fn init(&mut self, m: &mut impl Mem) {
        for i in 0..SLOTS {
            let wrap = i == SLOTS - 1;
            let at = TX_AT + i * DESC_BYTES;
            m.write(at, 0);
            m.write(at + 8, 0);
            m.write(at + 4, TXD_USED | if wrap { TXD_WRAP } else { 0 });
            let at = RX_AT + i * DESC_BYTES;
            m.write(at + 8, 0);
            m.write(at + 4, 0);
            m.write(at, RXD_USED | if wrap { RXD_WRAP } else { 0 });
        }
        for at in [TX_DUMMY_AT, RX_DUMMY_AT] {
            m.write(at + 8, 0);
            m.write(
                at,
                if at == TX_DUMMY_AT {
                    0
                } else {
                    RXD_USED | RXD_WRAP
                },
            );
            m.write(
                at + 4,
                if at == TX_DUMMY_AT {
                    TXD_USED | TXD_WRAP
                } else {
                    0
                },
            );
        }
        m.wmb();
        self.rx_prod = 0;
        self.rx_cons = 0;
        self.tx_prod = 0;
        self.tx_cons = 0;
    }

    /// The receive slots free for a buffer.
    /// Starts the counters of slots at `at` (the test of their wrap).
    #[cfg(test)]
    pub(crate) fn start_counts_at(&mut self, at: u32) {
        (self.rx_prod, self.rx_cons, self.tx_prod, self.tx_cons) = (at, at, at, at);
    }

    pub fn rx_free(&self) -> usize {
        SLOTS - (self.rx_prod.wrapping_sub(self.rx_cons)) as usize
    }

    /// The sending slots free for a frame.
    pub fn tx_free(&self) -> usize {
        SLOTS - (self.tx_prod.wrapping_sub(self.tx_cons)) as usize
    }

    /// The frames of sending the controller has not finished.
    pub fn tx_pending(&self) -> usize {
        (self.tx_prod.wrapping_sub(self.tx_cons)) as usize
    }

    /// Gives buffer `n` to the controller for a frame. False when every slot is given already.
    pub fn rx_give(&mut self, m: &mut impl Mem, n: u16) -> bool {
        if self.rx_free() == 0 {
            return false;
        }
        let i = slot(self.rx_prod);
        let at = RX_AT + i * DESC_BYTES;
        if !cfg!(feature = "break-no-invalidate-before") {
            m.clean_invalidate(n, 0, HDR_LEN + RX_BYTES);
        }
        let addr = self.layout.frame(n);
        m.write(at + 8, (addr >> 32) as u32);
        m.write(at + 4, 0);
        if !cfg!(feature = "break-no-barrier") {
            m.wmb();
        }
        let wrap = if i == SLOTS - 1 { RXD_WRAP } else { 0 };
        m.write(at, (addr as u32 & !(RXD_USED | RXD_WRAP)) | wrap);
        m.wmb();
        self.rx_buf[i] = n;
        self.rx_prod = self.rx_prod.wrapping_add(1);
        true
    }

    /// The next received frame, when the controller has finished one. The buffer is the
    /// program's again until `rx_give`.
    pub fn rx_take(&mut self, m: &mut impl Mem) -> Option<Rx> {
        if self.rx_prod == self.rx_cons {
            return None;
        }
        let i = slot(self.rx_cons);
        let at = RX_AT + i * DESC_BYTES;
        if m.read(at) & RXD_USED == 0 {
            return None;
        }
        m.rmb();
        let status = m.read(at + 4);
        let n = self.rx_buf[i];
        self.rx_cons = self.rx_cons.wrapping_add(1);
        if !cfg!(feature = "break-no-invalidate-after") {
            m.clean_invalidate(n, 0, HDR_LEN + RX_BYTES);
        }
        let len = (status & RXD_LEN_MASK) as usize;
        let whole = status & (RXD_SOF | RXD_EOF) == RXD_SOF | RXD_EOF;
        Some(Rx {
            n,
            len,
            ok: whole && status & RXD_BADFCS == 0 && len <= RX_BYTES,
        })
    }

    /// Whether the controller has finished a frame the program has not taken.
    pub fn rx_pending(&self, m: &mut impl Mem) -> bool {
        self.rx_prod != self.rx_cons
            && m.read(RX_AT + slot(self.rx_cons) * DESC_BYTES) & RXD_USED != 0
    }

    /// Puts the frame in buffer `n` (`len` bytes from `HDR_LEN`) on the sending ring. False when
    /// the ring is full or the length is not one of a frame. The caller writes STARTTX after.
    pub fn tx_push(&mut self, m: &mut impl Mem, n: u16, len: usize) -> bool {
        if self.tx_free() == 0 || len == 0 || len > TX_MAX {
            return false;
        }
        let i = slot(self.tx_prod);
        let at = TX_AT + i * DESC_BYTES;
        if !cfg!(feature = "break-no-clean") {
            m.clean(n, HDR_LEN, len);
        }
        let addr = self.layout.frame(n);
        m.write(at, addr as u32);
        m.write(at + 8, (addr >> 32) as u32);
        if !cfg!(feature = "break-no-barrier") {
            m.wmb();
        }
        let wrap = if i == SLOTS - 1 { TXD_WRAP } else { 0 };
        m.write(at + 4, len as u32 | TXD_LAST | wrap);
        m.wmb();
        self.tx_buf[i] = n;
        self.tx_prod = self.tx_prod.wrapping_add(1);
        true
    }

    /// The next frame of sending the controller finished.
    pub fn tx_reap(&mut self, m: &mut impl Mem) -> Option<Tx> {
        if self.tx_prod == self.tx_cons {
            return None;
        }
        let i = slot(self.tx_cons);
        let at = TX_AT + i * DESC_BYTES;
        let status = m.read(at + 4);
        if status & TXD_USED == 0 {
            return None;
        }
        m.rmb();
        let n = self.tx_buf[i];
        self.tx_cons = self.tx_cons.wrapping_add(1);
        Some(Tx {
            n,
            ok: status & (TXD_RLIMIT | TXD_CORRUPT | TXD_LCOLL) == 0,
        })
    }

    /// The offset of the descriptor of the last frame put on the sending ring.
    pub fn last_tx_desc(&self) -> usize {
        TX_AT + slot(self.tx_prod.wrapping_sub(1)) * DESC_BYTES
    }

    /// The next frame of sending on the ring, whatever the controller did with it: a restart of
    /// the path drops what has not left and takes the buffer back.
    pub fn tx_abandon(&mut self) -> Option<u16> {
        if self.tx_prod == self.tx_cons {
            return None;
        }
        let i = slot(self.tx_cons);
        self.tx_cons = self.tx_cons.wrapping_add(1);
        Some(self.tx_buf[i])
    }

    /// The proof for the registers after a restart: rings written anew, nothing taken or sent
    /// yet. The receive slots the program holds buffers of stay its own until given.
    pub(crate) fn restarted(&self) -> Option<Complete> {
        (self.rx_cons == 0 && self.tx_prod == 0).then_some(Complete(()))
    }

    /// The proof for the registers: all the receive slots are given.
    pub fn complete(&self) -> Option<Complete> {
        (self.rx_prod.wrapping_sub(self.rx_cons) == SLOTS as u32
            && self.rx_cons == 0
            && self.tx_prod == 0)
            .then_some(Complete(()))
    }
}

/// The planted fault `break-early-enable`: a proof made without the rings behind it.
#[doc(hidden)]
pub fn forged() -> Complete {
    Complete(())
}
