// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Offsets and bits of the registers, and the numbers of the structures in
//! memory. The values are those of OpenBSD's `sys/dev/usb/xhcireg.h`
//! (Copyright (c) 2014 Martin Pieuchot, 2010 Hans Petter Selasky,
//! BSD-2-Clause) and, where that header is silent, of FreeBSD's
//! `sys/dev/usb/controller/xhcireg.h` and `xhci.h` (Copyright (c) 2010 Hans
//! Petter Selasky, BSD-2-Clause). The names are ours.

// Capability registers, from the start of the window.
pub const CAPLENGTH: u32 = 0x00;
pub const HCSPARAMS1: u32 = 0x04;
pub const HCSPARAMS2: u32 = 0x08;
pub const HCCPARAMS1: u32 = 0x10;
pub const DBOFF: u32 = 0x14;
pub const RTSOFF: u32 = 0x18;

// Operational registers, from CAPLENGTH.
pub const USBCMD: u32 = 0x00;
pub const USBSTS: u32 = 0x04;
pub const PAGESIZE: u32 = 0x08;
pub const DNCTRL: u32 = 0x14;
pub const CRCR: u32 = 0x18;
pub const DCBAAP: u32 = 0x30;
pub const CONFIG: u32 = 0x38;
/// PORTSC of root port `n`, from 1.
pub const fn portsc(n: u8) -> u32 {
    0x400 + 0x10 * (n as u32 - 1)
}

pub const CMD_RUN: u32 = 1;
pub const CMD_RESET: u32 = 1 << 1;
pub const CMD_INTERRUPTS: u32 = 1 << 2;
pub const CMD_SYSTEM_ERROR: u32 = 1 << 3;

pub const STS_HALTED: u32 = 1;
pub const STS_SYSTEM_ERROR: u32 = 1 << 2;
pub const STS_EVENT: u32 = 1 << 3;
pub const STS_PORT: u32 = 1 << 4;
pub const STS_NOT_READY: u32 = 1 << 11;
pub const STS_CONTROLLER_ERROR: u32 = 1 << 12;

pub const CRCR_CYCLE: u32 = 1;
pub const CRCR_ABORT: u32 = 1 << 2;
pub const CRCR_RUNNING: u32 = 1 << 3;

pub const PORT_CONNECTED: u32 = 1;
pub const PORT_ENABLED: u32 = 1 << 1;
pub const PORT_OVER_CURRENT: u32 = 1 << 3;
pub const PORT_RESET: u32 = 1 << 4;
pub const PORT_POWER: u32 = 1 << 9;
pub const fn port_speed(portsc: u32) -> u32 {
    (portsc >> 10) & 0xf
}
pub const PORT_CONNECT_CHANGE: u32 = 1 << 17;
pub const PORT_RESET_CHANGE: u32 = 1 << 21;
/// The change bits, each cleared by writing 1.
pub const PORT_CHANGES: u32 = 0x00fe_0000;
/// The bits a write must carry as zero unless it means them.
pub const PORT_COMMANDS: u32 = 0x80ff_01ff;

// Runtime registers of interrupter 0, from RTSOFF.
pub const IMAN: u32 = 0x20;
pub const IMOD: u32 = 0x24;
pub const ERSTSZ: u32 = 0x28;
pub const ERSTBA: u32 = 0x30;
pub const ERDP: u32 = 0x38;
pub const IMAN_PENDING: u32 = 1;
pub const IMAN_ENABLE: u32 = 1 << 1;
/// Event handler busy in the low word of ERDP.
pub const ERDP_BUSY: u32 = 1 << 3;

// Words of a TRB.
pub const TRB_CYCLE: u32 = 1;
pub const TRB_TOGGLE: u32 = 1 << 1;
pub const TRB_SHORT_INTERRUPT: u32 = 1 << 2;
pub const TRB_COMPLETION_INTERRUPT: u32 = 1 << 5;
pub const TRB_IMMEDIATE: u32 = 1 << 6;
pub const TRB_IN: u32 = 1 << 16;
pub const TRB_TRANSFER_OUT: u32 = 2 << 16;
pub const TRB_TRANSFER_IN: u32 = 3 << 16;

pub const TYPE_NORMAL: u32 = 1;
pub const TYPE_SETUP: u32 = 2;
pub const TYPE_DATA: u32 = 3;
pub const TYPE_STATUS: u32 = 4;
pub const TYPE_LINK: u32 = 6;
pub const TYPE_ENABLE_SLOT: u32 = 9;
pub const TYPE_DISABLE_SLOT: u32 = 10;
pub const TYPE_ADDRESS: u32 = 11;
pub const TYPE_CONFIGURE: u32 = 12;
pub const TYPE_EVALUATE: u32 = 13;
pub const TYPE_RESET_ENDPOINT: u32 = 14;
pub const TYPE_STOP_ENDPOINT: u32 = 15;
pub const TYPE_SET_DEQUEUE: u32 = 16;
pub const TYPE_NO_OP: u32 = 23;
pub const TYPE_TRANSFER_EVENT: u32 = 32;
pub const TYPE_COMMAND_EVENT: u32 = 33;
pub const TYPE_PORT_EVENT: u32 = 34;

pub const fn trb_type(word3: u32) -> u32 {
    (word3 >> 10) & 0x3f
}

pub const CODE_SUCCESS: u8 = 1;
pub const CODE_TRANSACTION: u8 = 4;
pub const CODE_STALL: u8 = 6;
pub const CODE_NO_SLOTS: u8 = 9;
pub const CODE_SHORT: u8 = 13;
pub const CODE_PARAMETER: u8 = 17;
pub const CODE_CONTEXT_STATE: u8 = 19;
pub const CODE_RING_STOPPED: u8 = 24;
pub const CODE_ABORTED: u8 = 25;
pub const CODE_STOPPED: u8 = 26;

// Speed identifiers of a slot context and of PORTSC.
pub const SPEED_FULL: u32 = 1;
pub const SPEED_LOW: u32 = 2;
pub const SPEED_HIGH: u32 = 3;

// Endpoint types of an endpoint context.
pub const EP_CONTROL: u32 = 4;
pub const EP_INTERRUPT_IN: u32 = 7;

/// Extended capability identifier of a Supported Protocol.
pub const CAPABILITY_PROTOCOL: u32 = 2;
