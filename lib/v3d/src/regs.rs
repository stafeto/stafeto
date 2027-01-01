// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The registers of the V3D 7.1, with the source of each number. No number here has been read
//! on the board yet: step 2 of the driver reads the identity and the state (stafeto#1901).
//!
//! The sources by name:
//! - "Ewok": EwokOS (Apache-2.0), commit 62a0cd6c,
//!   `raspi5/system/libs/videocore/src/v3d_g2d.c` and `v3d_3d.c`. Its authors took the map from
//!   the driver of Linux, so its numbers are second hand.
//! - "Mesa": Mesa 26.3.1 (MIT), `src/broadcom`.
//!
//! Only numbers and the meaning of bits come from those files.
//!
//! Two lists stand apart: [`linux_only`] holds the numbers that are known only from the driver
//! of Linux (GPL-2.0), taken as facts, and [`unconfirmed`] holds the numbers that none of the
//! sources above states.

/// A register block of the GPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Block {
    /// The hub, at 0x10_0200_0000 (device tree of the board).
    Hub,
    /// Core 0, at 0x10_0200_8000 (device tree).
    Core,
    /// The power and reset block inside the V3D, at 0x10_0203_0800 (device tree, binding).
    Sms,
}

// The hub.

/// AXI configuration (Ewok).
pub const HUB_AXICFG: u32 = 0x0000;
/// The value Ewok writes after a reset: the longest burst.
pub const HUB_AXICFG_MAX_BURST: u32 = 0xf;
/// Identity 0 (Ewok); it reads "VHUB".
pub const HUB_IDENT0: u32 = 0x0008;
pub const HUB_IDENT0_VHUB: u32 = 0x4255_4856;
/// Identity 3 (Ewok, Mesa): bits 15:8 are the revision.
pub const HUB_IDENT3: u32 = 0x0014;
/// Interrupt status and clear of the hub (Ewok).
pub const HUB_INT_STS: u32 = 0x0050;
pub const HUB_INT_CLR: u32 = 0x0058;
/// The causes of the MMU in the hub status: address over the cap, no entry, write refused (Ewok).
pub const HUB_INT_MMU: u32 = 1 << 3 | 1 << 4 | 1 << 5;
/// The cache of the page table (Ewok).
pub const MMUC_CONTROL: u32 = 0x1000;
pub const MMUC_ENABLE: u32 = 1 << 0;
pub const MMUC_FLUSH: u32 = 1 << 1;
pub const MMUC_FLUSHING: u32 = 1 << 2;
/// Control of the MMU (Ewok). The fault bits are sticky and cleared by writing one.
pub const MMU_CTL: u32 = 0x1200;
pub const MMU_ENABLE: u32 = 1 << 0;
pub const MMU_TLB_CLEAR: u32 = 1 << 2;
pub const MMU_TLB_CLEARING: u32 = 1 << 7;
pub const MMU_WRITE_INT: u32 = 1 << 10;
pub const MMU_WRITE_ABORT: u32 = 1 << 11;
pub const MMU_WRITE_FAULT: u32 = 1 << 12;
pub const MMU_PT_INVALID_ENABLE: u32 = 1 << 16;
pub const MMU_PT_INVALID_INT: u32 = 1 << 18;
pub const MMU_PT_INVALID_ABORT: u32 = 1 << 19;
pub const MMU_PT_INVALID_FAULT: u32 = 1 << 20;
pub const MMU_CAP_INT: u32 = 1 << 25;
pub const MMU_CAP_ABORT: u32 = 1 << 26;
pub const MMU_CAP_FAULT: u32 = 1 << 27;
pub const MMU_FAULTS: u32 = MMU_WRITE_FAULT | MMU_PT_INVALID_FAULT | MMU_CAP_FAULT;
/// The MMU as the driver runs it: the table, the check of the entries, and interrupt and abort
/// for each kind of violation (the design note, 4.2 item 6).
pub const MMU_CTL_RUN: u32 = MMU_ENABLE
    | MMU_PT_INVALID_ENABLE
    | MMU_PT_INVALID_INT
    | MMU_PT_INVALID_ABORT
    | MMU_WRITE_INT
    | MMU_WRITE_ABORT
    | MMU_CAP_INT
    | MMU_CAP_ABORT;
/// The page number of the table in use (Ewok).
pub const MMU_PT_PA_BASE: u32 = 0x1204;
/// The page that takes the refused accesses, and its enable bit (Ewok).
pub const MMU_ILLEGAL_ADDR: u32 = 0x1230;
pub const MMU_ILLEGAL_ENABLE: u32 = 1 << 31;

// Core 0.

/// Identity 0 (Ewok, Mesa): bits 31:24 are the major version.
pub const CTL_IDENT0: u32 = 0x0000;
/// Identity 1 (Ewok, Mesa): bits 3:0 are the minor version.
pub const CTL_IDENT1: u32 = 0x0004;
/// The caches of the slices; writing all four counts drops their lines (Ewok).
pub const CTL_SLCACTL: u32 = 0x0024;
pub const SLCACTL_ALL: u32 = 0x0f0f_0f0f;
/// The L2 cache of the texture unit (L2T): command, range (Ewok; the modes are also in Mesa,
/// `simulator/v3dx_simulator.c`).
pub const CTL_L2TCACTL: u32 = 0x0030;
pub const L2TCACTL_L2TFLS: u32 = 1 << 0;
pub const L2TCACTL_MODE_SHIFT: u32 = 1;
/// Write back and drop.
pub const L2T_FLUSH: u32 = 0;
/// Write back and keep.
pub const L2T_CLEAN: u32 = 2;
/// Drain the write combiner of the texture unit into the L2T.
pub const L2TCACTL_TMUWCF: u32 = 1 << 8;
pub const CTL_L2TFLSTA: u32 = 0x0034;
pub const CTL_L2TFLEND: u32 = 0x0038;
/// Interrupt status, clear and mask of the core (Ewok).
pub const CTL_INT_STS: u32 = 0x0050;
pub const CTL_INT_CLR: u32 = 0x0058;
pub const CTL_INT_MSK_SET: u32 = 0x0060;
pub const CTL_INT_MSK_CLR: u32 = 0x0064;
/// The current address of list thread 0, the binner (Ewok).
pub const CLE_CT0CA: u32 = 0x0110;
/// The return address of list thread 0: where a sub-list goes back to (Ewok).
pub const CLE_CT0RA: u32 = 0x0118;
/// The counts of the flushes that ended binning and rendering (Ewok).
pub const CLE_BFC: u32 = 0x0134;
pub const CLE_RFC: u32 = 0x0138;
/// The queue of thread 0 (the binner): tile state, list, tile memory (Ewok, Mesa).
pub const CLE_CT0QTS: u32 = 0x015c;
pub const CT0QTS_ENABLE: u32 = 1 << 1;
pub const CLE_CT0QBA: u32 = 0x0160;
/// Writing the end address starts the list (Ewok, Mesa).
pub const CLE_CT0QEA: u32 = 0x0168;
pub const CLE_CT0QMA: u32 = 0x0170;
pub const CLE_CT0QMS: u32 = 0x0174;
/// The queue of thread 1 (the renderer) (Ewok, Mesa).
pub const CLE_CT1QBA: u32 = 0x0164;
pub const CLE_CT1QEA: u32 = 0x016c;
/// The size of the overflow memory of the binner (Ewok).
pub const PTB_BPOS: u32 = 0x030c;
/// The state of the compute dispatcher (Ewok).
pub const CSD_STATUS: u32 = 0x0900;
/// A dispatch is queued, current or active.
pub const CSD_STATUS_BUSY: u32 = 1 << 0 | 1 << 1 | 3 << 2;

// The power and reset block.

/// The reset side of the block: writing `SMS_RESET` resets; bits 3:0 are the state (Ewok).
pub const SMS_REE: u32 = 0x0000;
pub const SMS_RESET: u32 = 4;
/// The power side of the block (Ewok).
pub const SMS_TEE: u32 = 0x0400;
pub const SMS_CLEAR_POWER_OFF: u32 = 1 << 29;
pub const SMS_STATE: u32 = 0xf;
pub const SMS_IDLE: u32 = 0;
pub const SMS_ISOLATING: u32 = 0xa;
pub const SMS_RESETTING: u32 = 0xb;

/// Numbers known only from the driver of Linux (GPL-2.0), as the design note records them
/// (stafeto#1900): the facts alone, taken from no code.
pub mod linux_only {
    /// Hub: the cap of the addresses the MMU accepts. The unit of the field is unknown, so the
    /// driver takes the raw value from its configuration; step 3 measures it.
    pub const MMU_ADDR_CAP: u32 = 0x1214;
    /// Hub: the two registers of the range that goes past the page table. Both must read zero.
    pub const MMU_BYPASS_FIRST: u32 = 0x121c;
    pub const MMU_BYPASS_LAST: u32 = 0x1220;
    /// Hub: the counts of the requests that the memory bus has yet to answer. The layout of the
    /// fields is unknown, so the driver waits for the whole word to read zero.
    pub const GMP_STATUS: u32 = 0x0600;
    /// Hub: bit 1 asks the GMP to stop the requests to the bus.
    pub const GMP_CFG: u32 = 0x0604;
    pub const GMP_CFG_STOP: u32 = 1 << 1;
}

/// Numbers that neither Ewok, Mesa nor the design note states. Each one follows from the order
/// of the neighbouring registers or is the usual layout of the older V3D, and each has to be
/// confirmed before a step writes to the board with it.
pub mod unconfirmed {
    /// Core: the current address of list thread 1; the registers of the two threads alternate.
    pub const CLE_CT1CA: u32 = 0x0114;
    /// Core: the return address of list thread 1.
    pub const CLE_CT1RA: u32 = 0x011c;
    /// Core: the address of the overflow memory of the binner, beside `PTB_BPOS`.
    pub const PTB_BPOA: u32 = 0x0308;
    /// Core interrupt: the end of rendering and the end of binning.
    pub const INT_FRDONE: u32 = 1 << 0;
    pub const INT_FLDONE: u32 = 1 << 1;
    /// Hub: mask set and clear, at the offsets of the core's.
    pub const HUB_INT_MSK_SET: u32 = 0x0060;
    pub const HUB_INT_MSK_CLR: u32 = 0x0064;
    /// The bits of the flush counts that are compared.
    pub const FLUSH_COUNT_MASK: u32 = 0xff;
}
