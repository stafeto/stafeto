// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The registers and the descriptor bits of the data path of the controller. The offsets and the
//! bits are the facts listed in `NOTICE` (OpenBSD if_cad.c, ISC).

pub use crate::{NETCFG, NETCTL, NETSR};

pub const NETCTL_RXEN: u32 = 1 << 2;
pub const NETCTL_TXEN: u32 = 1 << 3;
pub const NETCTL_STATCLR: u32 = 1 << 5;
pub const NETCTL_STARTTX: u32 = 1 << 9;

pub const NETCFG_100: u32 = 1 << 0;
pub const NETCFG_FDEN: u32 = 1 << 1;
pub const NETCFG_COPYALL: u32 = 1 << 4;
pub const NETCFG_BCASTDI: u32 = 1 << 5;
pub const NETCFG_MCASTHASHEN: u32 = 1 << 6;
pub const NETCFG_UCASTHASHEN: u32 = 1 << 7;
pub const NETCFG_1536RXEN: u32 = 1 << 8;
pub const NETCFG_1000: u32 = 1 << 10;
pub const NETCFG_PCSSEL: u32 = 1 << 11;
pub const NETCFG_RXOFFS_MASK: u32 = 0x3 << 14;
pub const NETCFG_FCSREM: u32 = 1 << 17;
pub const NETCFG_RXCSUMEN: u32 = 1 << 24;
pub const NETCFG_SGMIIEN: u32 = 1 << 27;

pub const DMACR: usize = 0x10;
pub const DMACR_BLEN_MASK: u32 = 0x1f;
pub const DMACR_BLEN_16: u32 = 0x10;
pub const DMACR_ES_PDATA: u32 = 1 << 7;
pub const DMACR_ES_DESCR: u32 = 1 << 6;
pub const DMACR_RXSIZE_MASK: u32 = 0x3 << 8;
pub const DMACR_RXSIZE_8K: u32 = 0x3 << 8;
pub const DMACR_TXSIZE: u32 = 1 << 10;
pub const DMACR_TXCSUMEN: u32 = 1 << 11;
pub const DMACR_RXBUF_SHIFT: u32 = 16;
pub const DMACR_RXBUF_MASK: u32 = 0xff << 16;
pub const DMACR_AHBDISC: u32 = 1 << 24;
pub const DMACR_DMA64: u32 = 1 << 30;

pub const TXSR: usize = 0x14;
pub const TXSR_TXGO: u32 = 1 << 3;
pub const RXQBASE: usize = 0x18;
pub const TXQBASE: usize = 0x1c;
pub const RXSR: usize = 0x20;
pub const ISR: usize = 0x24;
/// The interrupt registers: the causes (cleared by writing them back), the enable and the disable
/// of each, one bit a cause (OpenBSD if_cad.c, `GEM_ISR`, `GEM_IER`, `GEM_IDR`, `GEM_IXR_*`).
pub const IER: usize = 0x28;
pub const IDR: usize = 0x2c;
pub const IXR_RXDONE: u32 = 1 << 1;
pub const IXR_TXDONE: u32 = 1 << 7;
pub const IXR_RXOVR: u32 = 1 << 10;
pub const IXR_HRESP: u32 = 1 << 11;
/// A frame of sending failed: the retry limit or a late collision, a frame the bus corrupted
/// (FreeBSD if_cgem_hw.h, `CGEM_INTR_*`, BSD-2-Clause).
pub const IXR_TXERR: u32 = 1 << 5 | 1 << 6;
/// The causes the driver takes: frames in and out, an overrun of receiving and a bus error.
pub const IXR_TAKEN: u32 = IXR_RXDONE | IXR_TXDONE | IXR_RXOVR | IXR_HRESP | IXR_TXERR;

pub const LADDRL0: usize = 0x88;
pub const LADDRH0: usize = 0x8c;
/// The four filters of addresses, 8 bytes apart.
pub const LADDR_COUNT: usize = 4;

pub const CFG6: usize = 0x294;
pub const CFG6_DMA64: u32 = 1 << 23;
pub const CFG6_PRIQ_MASK: u32 = 0xffff;
pub const CFG8: usize = 0x29c;
pub const MAX_PRIQ: usize = 16;
pub const TXQ1BASE: usize = 0x440;
pub const RXQ1BASE: usize = 0x480;
pub const QBASE_DISABLE: u32 = 1;
pub const TXQBASEHI: usize = 0x4c8;
pub const RXQBASEHI: usize = 0x4d4;
pub const SCR_TYPE1: usize = 0x500;
pub const SCR_TYPE2: usize = 0x540;
pub const RXQ8BASE: usize = 0x5c0;

/// The statistics (clear on read) the proofs show.
pub const TXCNT: usize = 0x108;
pub const TX64CNT: usize = 0x118;
pub const TX65CNT: usize = 0x11c;
pub const TX1024CNT: usize = 0x12c;
pub const TXURUNCNT: usize = 0x134;
pub const SNGLCOLLCNT: usize = 0x138;
pub const MULTICOLLCNT: usize = 0x13c;
pub const EXCESSCOLLCNT: usize = 0x140;
pub const LATECOLLCNT: usize = 0x144;
pub const RXCNT: usize = 0x158;
pub const RX64CNT: usize = 0x168;
pub const RX65CNT: usize = 0x16c;
pub const RX1024CNT: usize = 0x17c;
pub const RXUNDRCNT: usize = 0x184;
pub const RXOVRCNT: usize = 0x188;
pub const RXJABCNT: usize = 0x18c;
pub const RXFCSCNT: usize = 0x190;
pub const RXLENGTHCNT: usize = 0x194;
pub const RXSYMBCNT: usize = 0x198;
pub const RXALIGNCNT: usize = 0x19c;
pub const RXRESERRCNT: usize = 0x1a0;
pub const RXORCNT: usize = 0x1a4;

/// Receive descriptor, word 0: bit 0 says software owns the descriptor, bit 1 is the end of the
/// ring, the rest is the address of the buffer (4-byte aligned).
pub const RXD_USED: u32 = 1 << 0;
pub const RXD_WRAP: u32 = 1 << 1;
/// Receive descriptor, word 1: the length of the frame and the first/last flags.
pub const RXD_LEN_MASK: u32 = 0x1fff;
pub const RXD_BADFCS: u32 = 1 << 13;
pub const RXD_SOF: u32 = 1 << 14;
pub const RXD_EOF: u32 = 1 << 15;

/// Send descriptor, word 1: the length, the last-buffer flag, the end of the ring and the
/// software-owned bit (set by the controller once the frame went out).
pub const TXD_LEN_MASK: u32 = 0x3fff;
pub const TXD_LAST: u32 = 1 << 15;
pub const TXD_LCOLL: u32 = 1 << 26;
pub const TXD_CORRUPT: u32 = 1 << 27;
pub const TXD_RLIMIT: u32 = 1 << 29;
pub const TXD_WRAP: u32 = 1 << 30;
pub const TXD_USED: u32 = 1 << 31;
