// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The SDIO card of the model: the radio chip of a Raspberry Pi 5 as its start sees it, and
//! the block of the board beside the controller. The values the firmware leaves are those a
//! read-only probe of the board found (stafeto#1926).
//!
//! The model panics on what the recognition must never do: a command of a memory card, a
//! transfer of data, an ask for 1.8 V, a write of a register of the chip other than the enable
//! of a function and the window of the backplane, an access of the block of the board outside
//! its two words. That the card hears no command until the block says "present" in SD mode is
//! an assumption of the model.

use super::*;
use crate::sdio::{Bus, CFG_MODE, CFG_MODE_SD, CFG_PRESENT, CFG_PRESENT_CLEAR, CFG_PRESENT_SET};
use std::collections::BTreeMap;

/// The maker and device tuple, after a function tuple.
const CIS: [u8; 11] = [0x21, 2, 0x0C, 0, 0x20, 4, 0xD0, 0x02, 0x45, 0x43, 0xFF];
const CIS_AT: u32 = 0x1000;
const CHIP: u32 = 0x1526_4345;
/// Where the chip word stands on the chip's bus.
const CHIP_BUS: u32 = 0x1800_0000;
const RCA: u32 = 1;
/// The OCR of the card as the board read it before it was ready: three functions, the window
/// of voltages. Ready sets bit 31.
const OCR: u32 = 0x30FF_FF00;

/// What goes wrong with the SDIO card.
#[derive(Clone, Debug)]
pub struct SdioFaults {
    /// So many CMD5 at the start have no answer.
    pub silent_cmd5: u32,
    /// Bit 23 of the Host Control word reads clear, which the board has never shown.
    pub boot_ack_clear: bool,
    /// CMD5 never says ready.
    pub never_ready: bool,
    /// Function 1 never becomes ready.
    pub function_stuck: bool,
    /// Every R5 carries the general error flag.
    pub error_flag: bool,
    /// The words of the board block do not keep what is written.
    pub cfg_stuck: bool,
    /// A removal latched before the reset of the controller is still read while the reset is
    /// polled for.
    pub removal_latched: bool,
    /// The write of "present" makes the controller see the card leave its slot, as a change
    /// of the detection does.
    pub cfg_removes: bool,
    /// A bit of the block of the board that nobody names moves by itself.
    pub cfg_live_bit: bool,
    /// The bus power does not come on.
    pub power_stuck: bool,
    /// A reset of the whole controller leaves the 1.8 V bit.
    pub signal_18_stays: bool,
    /// The information structure as the card shows it.
    pub cis: Vec<u8>,
    /// The chip word behind the window.
    pub chip: u32,
}

impl Default for SdioFaults {
    fn default() -> SdioFaults {
        SdioFaults {
            boot_ack_clear: false,
            silent_cmd5: 0,
            never_ready: false,
            function_stuck: false,
            error_flag: false,
            cfg_stuck: false,
            removal_latched: false,
            cfg_removes: false,
            cfg_live_bit: false,
            power_stuck: false,
            signal_18_stays: false,
            cis: CIS.to_vec(),
            chip: CHIP,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct Sdio {
    /// The power of the chip is up: its lines are high.
    pub(super) raised: bool,
    pub(super) faults: SdioFaults,
    /// The words at 0x00 and 0x44 of the block of the board.
    pub(super) cfg: [u32; 2],
    ready_at: Option<u64>,
    ready: bool,
    addressed: bool,
    selected: bool,
    enabled: u8,
    enabled_at: u64,
    window: [u8; 3],
    op_conditions: u32,
    /// The bytes of the chip's bus that were written.
    pub(super) bus: BTreeMap<u32, u8>,
    /// The block of CMD53 in the buffer of the controller.
    block: Option<Block>,
    /// The bytes of the frames of function 2 that the card has to give, and those it was given.
    pub(super) waiting: std::collections::VecDeque<u8>,
    pub(super) sent: std::vec::Vec<u8>,
}

#[derive(Clone, Debug)]
struct Block {
    function: u32,
    at: u32,
    read: bool,
    len: usize,
    done: usize,
    bytes: [u8; 64],
}

impl Sdio {
    /// The state as the firmware leaves it: the chip without power.
    pub(super) fn left_by_the_firmware() -> Sdio {
        Sdio {
            cfg: [0x4000_3C03, 0],
            ..Sdio::default()
        }
    }

    fn hears(&self) -> bool {
        self.raised
            && self.cfg[0] & CFG_PRESENT_SET != 0
            && self.cfg[0] & CFG_PRESENT_CLEAR == 0
            && self.cfg[1] & CFG_MODE_SD != 0
    }
}

impl State {
    /// The command register was written with an SDIO card in the slot.
    pub(super) fn sdio_command(&mut self, command: u32, mode: u32) {
        let index = (command >> CMD_NUMBER_SHIFT) as u8 & 0x3F;
        assert!(
            [3, 5, 7, 52, 53].contains(&index),
            "CMD{index} is no command of the recognition"
        );
        assert_eq!(command & CMD_DATA != 0, index == 53, "CMD{index} and data");
        assert!(mode & MODE_DMA == 0, "CMD{index} with DMA");
        assert!(
            self.host2 & H2_SIGNAL_18 == 0,
            "CMD{index} with the lines at 1.8 V"
        );
        self.commands.push(index);
        let checked = command & (CMD_CRC | CMD_INDEX);
        assert_eq!(
            checked,
            if index == 5 { 0 } else { CMD_CRC | CMD_INDEX },
            "the checks of the response of CMD{index}"
        );
        let done = self.now + 1_000;
        let frequency = self.frequency();
        let mut card = self.sdio.take().expect("an SDIO card");
        let argument = self.argument;
        let now = self.now;
        // A card that does not hear, no power, no clock, a clock too fast or too young.
        let heard = card.hears()
            && frequency != 0
            // A card that is selected takes the clock of the default speed.
            && frequency <= if card.selected { 25_000_000 } else { 400_000 }
            && now >= self.clock_on_at + 100 * 1_000_000_000 / frequency;
        let response = if heard && !take(&mut self.faults.no_answer, index) {
            card.answer(index, argument, now)
        } else {
            None
        };
        self.sdio = Some(card);
        let Some(response) = response else {
            // A command with both faults sees a conflict on the line.
            let crc = take(&mut self.faults.response_crc, index);
            let bits = ERR_CMD_TIMEOUT | if crc { ERR_CMD_CRC } else { 0 };
            self.command = Some((done, bits));
            return;
        };
        if take(&mut self.faults.response_crc, index) {
            self.command = Some((done, ERR_CMD_CRC));
            return;
        }
        self.response[0] = response;
        self.command = Some((done, INT_COMMAND));
        if index == 53 {
            assert!(
                mode & MODE_READ != 0 || argument >> 31 != 0,
                "the direction of CMD53"
            );
            assert_eq!(mode & MODE_READ != 0, argument >> 31 == 0, "the direction");
            let card = self.sdio.as_ref().expect("an SDIO card");
            let block = card.block.as_ref().expect("a block of CMD53");
            assert_eq!(self.block, block.len as u32 | 1 << 16, "the block register");
            let ready = if block.read {
                INT_BUFFER_READ
            } else {
                INT_BUFFER_WRITE
            };
            self.command = Some((done, INT_COMMAND | (ready & self.status_enable)));
        }
        if command & 3 == CMD_RESP_48_BUSY {
            self.transfer = Some(Transfer {
                at: done + 1_000,
                payload: None,
                mode: 0,
                command: index,
                target: None,
                bytes: Vec::new(),
            });
        }
    }
}

impl Sdio {
    /// The card takes a command: None when it does not answer.
    fn answer(&mut self, index: u8, arg: u32, now: u64) -> Option<u32> {
        match index {
            5 => {
                assert!(arg & (1 << 24) == 0, "CMD5 asked for 1.8 V");
                self.op_conditions += 1;
                assert!(self.op_conditions < 1_000, "CMD5 with no end");
                if self.faults.silent_cmd5 > 0 {
                    self.faults.silent_cmd5 -= 1;
                    return None;
                }
                if arg == 0 {
                    return Some(OCR);
                }
                let at = *self.ready_at.get_or_insert(now + 30_000_000);
                self.ready = now >= at && !self.faults.never_ready;
                Some(OCR | u32::from(self.ready) << 31)
            }
            3 if self.ready => {
                self.addressed = true;
                Some(RCA << 16)
            }
            7 if self.addressed && arg >> 16 == RCA => {
                self.selected = true;
                Some(0)
            }
            52 if self.selected => Some(self.register(arg, now)),
            53 if self.selected => Some(self.extended(arg)),
            _ => None,
        }
    }

    /// A byte of the chip's bus.
    fn bus_byte(&self, address: u32) -> u8 {
        if (CHIP_BUS..CHIP_BUS + 4).contains(&address) {
            return self.faults.chip.to_le_bytes()[(address - CHIP_BUS) as usize];
        }
        self.bus.get(&address).copied().unwrap_or(0)
    }

    /// The base of the window of the bus.
    fn base(&self) -> u32 {
        let [low, middle, high] = self.window;
        u32::from(low & 0x80) << 8 | u32::from(middle) << 16 | u32::from(high) << 24
    }

    /// CMD53: one block of at most 64 bytes inside the window.
    fn extended(&mut self, arg: u32) -> u32 {
        assert!(
            self.enabled & 2 != 0,
            "the backplane of a function that is off"
        );
        let function = (arg >> 28) & 7;
        assert!(
            function == 1 || function == 2,
            "CMD53 of function {function}"
        );
        assert_eq!(arg & (1 << 27), 0, "CMD53 in block mode");
        let read = arg >> 31 == 0;
        assert_eq!(
            arg & (1 << 26) != 0,
            function == 1 || !read,
            "the address of CMD53 of function {function}"
        );
        assert!(
            function == 1 || self.enabled & 4 != 0,
            "a frame of a function that is off"
        );
        let (address, count) = (((arg >> 9) & 0x1_FFFF), (arg & 0x1FF) as usize);
        assert!(
            count != 0 && count <= 64 && count % 4 == 0,
            "a count of {count}"
        );
        assert!(
            address >= 0x8000 && address as usize + count <= 0x10000,
            "CMD53 across the window: {address:#x} and {count}"
        );
        let at = self.base() + (address - 0x8000);
        let mut bytes = [0; 64];
        for (i, byte) in (0..).zip(&mut bytes[..count]) {
            *byte = match (read, function) {
                (true, 1) => self.bus_byte(at + i),
                (true, _) => self.waiting.pop_front().unwrap_or(0),
                _ => 0,
            };
        }
        self.block = Some(Block {
            function,
            at,
            read,
            len: count,
            done: 0,
            bytes,
        });
        0
    }

    /// A word leaves the buffer of the controller. True when the block is through.
    pub(super) fn buffer_read(&mut self) -> (u32, bool) {
        let block = self.block.as_mut().expect("a read of an empty buffer");
        assert!(
            block.read && block.done < block.len,
            "a read past the block"
        );
        let word = block.bytes[block.done..block.done + 4]
            .try_into()
            .expect("4");
        block.done += 4;
        (u32::from_le_bytes(word), block.done == block.len)
    }

    /// A word enters it. The block reaches the bus when it is whole.
    pub(super) fn buffer_write(&mut self, value: u32) -> bool {
        let block = self.block.as_mut().expect("a write with no block");
        assert!(
            !block.read && block.done < block.len,
            "a write past the block"
        );
        block.bytes[block.done..block.done + 4].copy_from_slice(&value.to_le_bytes());
        block.done += 4;
        let whole = block.done == block.len;
        if whole && block.function == 2 {
            self.sent.extend_from_slice(&block.bytes[..block.len]);
        } else if whole {
            for (i, byte) in (0..).zip(&block.bytes[..block.len]) {
                self.bus.insert(block.at + i, *byte);
            }
        }
        whole
    }

    fn register(&mut self, arg: u32, now: u64) -> u32 {
        let write = arg >> 31 != 0;
        let function = (arg >> 28) & 7;
        let address = (arg >> 9) & 0x1_FFFF;
        let value = arg as u8;
        if self.faults.error_flag {
            return 0x0800;
        }
        let byte = match (function, address, write) {
            (0, 0x02, true) => {
                if value & 2 != 0 && self.enabled & 2 == 0 {
                    self.enabled_at = now;
                }
                assert!(value == 2 || value == 6, "a write of the function enable");
                self.enabled = value;
                value
            }
            (0, 0x210 | 0x211, true) => value,
            (0, 0x02, false) => self.enabled,
            (0, 0x03, false) => {
                let up = !self.faults.function_stuck && now >= self.enabled_at + 5_000_000;
                if up { self.enabled } else { 0 }
            }
            (0, 0x09..=0x0B, false) => (CIS_AT >> (8 * (address - 0x09))) as u8,
            (0, _, false) if address >= CIS_AT => self
                .faults
                .cis
                .get((address - CIS_AT) as usize)
                .copied()
                .unwrap_or(0xFF),
            (1, 0x1000D..=0x1000F, true) => value,
            (1, 0x1000A..=0x1000C, true) => {
                assert!(
                    self.enabled & 2 != 0,
                    "the window of a function that is off"
                );
                self.window[(address - 0x1000A) as usize] = value;
                value
            }
            (1, 0x8000..=0x8003, false) => {
                assert!(
                    self.enabled & 2 != 0,
                    "the backplane of a function that is off"
                );
                if self.window == [0x00, 0x00, 0x18] {
                    self.faults.chip.to_le_bytes()[(address - 0x8000) as usize]
                } else {
                    0xFF
                }
            }
            _ => panic!("the register {address:#x} of function {function}, write {write}"),
        };
        u32::from(byte)
    }
}

impl Bus for &Model {
    fn cfg_read32(&self, offset: u32) -> u32 {
        let mut s = self.state.borrow_mut();
        s.now += ACCESS_NS;
        let card = s.sdio.as_ref().expect("a board with an SDIO card");
        let live = u32::from(card.faults.cfg_live_bit && card.cfg[1] != 0) << 8;
        match offset {
            CFG_PRESENT => card.cfg[0] ^ live,
            CFG_MODE => card.cfg[1] ^ live,
            _ => panic!("a read of the word {offset:#x} of the block of the board"),
        }
    }

    fn cfg_write32(&self, offset: u32, value: u32) {
        let mut s = self.state.borrow_mut();
        s.now += ACCESS_NS;
        let card = s.sdio.as_mut().expect("a board with an SDIO card");
        let (word, named) = match offset {
            CFG_PRESENT => (0, CFG_PRESENT_SET | CFG_PRESENT_CLEAR),
            CFG_MODE => (1, CFG_MODE_SD),
            _ => panic!("a write of the word {offset:#x} of the block of the board"),
        };
        assert_eq!(
            (card.cfg[word] ^ value) & !named,
            0,
            "a bit of the block of the board changed that is not named"
        );
        let removes = offset == CFG_PRESENT && card.faults.cfg_removes;
        if !card.faults.cfg_stuck {
            card.cfg[word] = value;
        }
        if removes {
            s.status |= s.status_enable & INT_REMOVAL;
        }
    }
}
