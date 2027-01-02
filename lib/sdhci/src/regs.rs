// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The registers of the standard SD host controller as 32-bit words (SD Host Controller
//! Simplified Specification 4.20, chapter 2). The narrower registers are fields of a word.

/// The bytes of the standard register set of one slot.
pub const WINDOW: u32 = 0x100;

/// Block size (bits 11:0) and 16-bit block count (bits 31:16), 2.2.2 and 2.2.3.
pub const BLOCK: u32 = 0x04;
/// The port of the buffer of data, 4 bytes at a time.
pub const BUFFER: u32 = 0x20;
/// The argument of the command, 2.2.4.
pub const ARGUMENT: u32 = 0x08;
/// Transfer mode (bits 15:0) and command (bits 31:16), 2.2.5 and 2.2.6. A write of the upper
/// half sends the command.
pub const COMMAND: u32 = 0x0C;
/// The response, four words, 2.2.7.
pub const RESPONSE: u32 = 0x10;
/// Present state, 2.2.9.
pub const PRESENT: u32 = 0x24;
/// Host control 1, power control, block gap and wakeup, 2.2.11 to 2.2.14.
pub const HOST: u32 = 0x28;
/// Clock control, timeout control and software reset, 2.2.15 to 2.2.17.
pub const CLOCK: u32 = 0x2C;
/// Normal (bits 15:0) and error (bits 31:16) interrupt status, 2.2.18 and 2.2.19.
pub const STATUS: u32 = 0x30;
/// The enables of the status bits, 2.2.20 and 2.2.21.
pub const STATUS_ENABLE: u32 = 0x34;
/// The enables of the interrupt line, 2.2.22 and 2.2.23.
pub const SIGNAL_ENABLE: u32 = 0x38;
/// Auto CMD error status (bits 15:0) and host control 2 (bits 31:16), 2.2.24 and 2.2.25.
pub const HOST2: u32 = 0x3C;
/// Capabilities, the lower word, 2.2.26.
pub const CAPS: u32 = 0x40;
/// The upper word of the capabilities (2.2.26).
pub const CAPS_1: u32 = 0x44;
/// ADMA system address, two words, 2.2.31.
pub const ADMA: u32 = 0x58;
pub const ADMA_HIGH: u32 = 0x5C;
/// Slot interrupt status and the version of the controller (bits 23:16), 2.3.16.
pub const VERSION: u32 = 0xFC;

pub const MODE_DMA: u32 = 1 << 0;
pub const MODE_COUNT: u32 = 1 << 1;
pub const MODE_AUTO_CMD12: u32 = 1 << 2;
pub const MODE_READ: u32 = 1 << 4;
pub const MODE_MULTI: u32 = 1 << 5;

pub const CMD_SHIFT: u32 = 16;
pub const CMD_RESP_136: u32 = 1;
pub const CMD_RESP_48: u32 = 2;
pub const CMD_RESP_48_BUSY: u32 = 3;
pub const CMD_CRC: u32 = 1 << 3;
pub const CMD_INDEX: u32 = 1 << 4;
pub const CMD_DATA: u32 = 1 << 5;
pub const CMD_ABORT: u32 = 3 << 6;
pub const CMD_NUMBER_SHIFT: u32 = 8;

pub const PS_CMD_INHIBIT: u32 = 1 << 0;
pub const PS_DAT_INHIBIT: u32 = 1 << 1;
pub const PS_DAT_ACTIVE: u32 = 1 << 2;
pub const PS_INSERTED: u32 = 1 << 16;
pub const PS_DAT0: u32 = 1 << 20;
pub const PS_DAT: u32 = 0xF << 20;
/// The level of the command line.
pub const PS_CMD_LEVEL: u32 = 1 << 24;

pub const HC_WIDTH4: u32 = 1 << 1;
pub const HC_HIGH_SPEED: u32 = 1 << 2;
pub const HC_DMA_ADMA32: u32 = 2 << 3;
pub const HC_DMA_ADMA64: u32 = 3 << 3;
pub const HC_POWER: u32 = 1 << 8;
pub const HC_VOLTS_33: u32 = 7 << 9;

pub const CLK_INTERNAL: u32 = 1 << 0;
pub const CLK_STABLE: u32 = 1 << 1;
pub const CLK_SD: u32 = 1 << 2;
pub const TIMEOUT_SHIFT: u32 = 16;
pub const TIMEOUT_MAX: u32 = 0xE;
pub const RESET_ALL: u32 = 1 << 24;
pub const RESET_CMD: u32 = 1 << 25;
pub const RESET_DAT: u32 = 1 << 26;
pub const RESETS: u32 = RESET_ALL | RESET_CMD | RESET_DAT;

pub const INT_COMMAND: u32 = 1 << 0;
pub const INT_TRANSFER: u32 = 1 << 1;
/// The buffer of the controller takes a block, and holds one (2.2.18).
pub const INT_BUFFER_WRITE: u32 = 1 << 4;
pub const INT_BUFFER_READ: u32 = 1 << 5;
pub const INT_REMOVAL: u32 = 1 << 7;
pub const INT_ERROR: u32 = 1 << 15;
pub const ERR_CMD_TIMEOUT: u32 = 1 << 16;
pub const ERR_CMD_CRC: u32 = 1 << 17;
pub const ERR_CMD_END: u32 = 1 << 18;
pub const ERR_CMD_INDEX: u32 = 1 << 19;
pub const ERR_DATA_TIMEOUT: u32 = 1 << 20;
pub const ERR_DATA_CRC: u32 = 1 << 21;
pub const ERR_DATA_END: u32 = 1 << 22;
pub const ERR_AUTO_CMD: u32 = 1 << 24;
pub const ERR_ADMA: u32 = 1 << 25;
/// Every error bit of the standard and of the vendor.
pub const ERRORS: u32 = 0xFFFF_0000;

pub const H2_UHS_SHIFT: u32 = 16;
pub const H2_UHS: u32 = 7 << 16;
pub const H2_UHS_SDR25: u32 = 1 << 16;
pub const H2_SIGNAL_18: u32 = 1 << 19;
pub const H2_TUNING: u32 = 3 << 22;
pub const H2_ADMA2_26: u32 = 1 << 26;
pub const H2_VERSION4: u32 = 1 << 28;
pub const H2_ADDRESS_64: u32 = 1 << 29;
pub const H2_PRESET: u32 = 1 << 31;

pub const CAP_TIMEOUT_FREQ: u32 = 0x3F;
pub const CAP_TIMEOUT_MHZ: u32 = 1 << 7;
pub const CAP_BASE_SHIFT: u32 = 8;
pub const CAP_ADMA2: u32 = 1 << 19;
pub const CAP_HIGH_SPEED: u32 = 1 << 21;
pub const CAP_33V: u32 = 1 << 24;
pub const CAP_64BIT_V3: u32 = 1 << 28;

/// The values of the version field.
pub const VERSION_3: u32 = 2;

/// The attributes of an ADMA2 descriptor line (1.13.3): valid, end, transfer.
pub const ADMA_TRAN_END: u32 = 0x23;
