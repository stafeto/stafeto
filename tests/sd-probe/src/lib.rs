// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The first look at the SD card's controller of a Raspberry Pi 5 (stafeto#1616, step 1): what
//! the firmware left in it. The controller is an SDHCI host at 0x10_00ff_f000 (`mmc@fff000` of
//! the board's device tree), and the registers decoded here are those of the SD Host Controller
//! Simplified Specification. Every access is a read, the buffer data port is left out, and no
//! command goes to the card.
//!
//! Three blocks are printed word by word, each after a pause and a line that names it, so that
//! the last line on the console tells which read stopped the machine: the standard registers,
//! 16 words of the always-on GPIO bank `gio_aon`, whose lines switch the card's power and
//! signalling voltage, and last the vendor's block `cfg` at 0x400 of the controller's page. The
//! block is read up to 0x1d0: on the board a read between 0x1d0 and 0x1df raises an SError,
//! which stops the kernel.

#![no_std]

use core::fmt::Write;

/// The bytes of the standard registers and of the block `cfg`.
pub const HOST_LEN: usize = 0x100;
pub const CFG_LEN: usize = 0x1d0;
/// The words of `gio_aon` printed.
pub const GIO_WORDS: usize = 16;
/// The buffer data port: a read takes a word out of the controller's buffer.
pub const DATA_PORT: usize = 0x20;

pub const PRESENT_STATE: usize = 0x24;
/// Host Control 1, Power Control, and two bytes of gaps and wake-up.
pub const HOST_CONTROL: usize = 0x28;
/// Clock Control, Timeout Control, Software Reset.
pub const CLOCK_CONTROL: usize = 0x2c;
/// The errors of Auto CMD and Host Control 2.
pub const HOST_CONTROL_2: usize = 0x3c;
pub const CAPABILITIES: usize = 0x40;
pub const CAPABILITIES_HIGH: usize = 0x44;
/// The interrupt status of the slots and the version.
pub const VERSION: usize = 0xfc;

/// The reads of the probe.
pub trait Hw {
    /// A 32-bit read at `offset` of the standard registers.
    fn host(&self, offset: usize) -> u32;
    /// A 32-bit read at `offset` of the block `cfg`.
    fn cfg(&self, offset: usize) -> u32;
    /// A 32-bit read of word `index` of `gio_aon`.
    fn gio(&self, index: usize) -> u32;
    /// The pause before the first read of a block.
    fn settle(&self);
}

/// The standard registers as read.
struct Host([u32; HOST_LEN / 4]);

impl Host {
    fn word(&self, offset: usize) -> u32 {
        self.0[offset / 4]
    }
}

fn yes(value: u32, bit: u32) -> &'static str {
    if value & 1 << bit != 0 { "yes" } else { "no" }
}

/// Prints four words to a line, with the offset of the first; `skip` names a word left unread.
fn dump(
    out: &mut impl Write,
    block: &str,
    words: usize,
    skip: Option<usize>,
    mut read: impl FnMut(usize) -> u32,
    mut keep: impl FnMut(usize, u32),
) {
    for row in (0..words).step_by(4) {
        let mut values = [None; 4];
        for (i, value) in values.iter_mut().enumerate().take(words - row) {
            let at = (row + i) * 4;
            if skip != Some(at) {
                let v = read(at);
                keep(at, v);
                *value = Some(v);
            }
        }
        let _ = write!(out, "sd: {block} {:03x}:", row * 4);
        for value in &values[..(words - row).min(4)] {
            let _ = match value {
                Some(v) => write!(out, " {v:08x}"),
                None => write!(out, " --------"),
            };
        }
        let _ = writeln!(out);
    }
}

/// The probe: the three blocks, then what the standard registers say.
pub fn run(hw: &impl Hw, out: &mut impl Write) {
    let mut host = Host([0; HOST_LEN / 4]);
    let _ = writeln!(out, "sd: reading the standard registers");
    hw.settle();
    dump(
        out,
        "host",
        HOST_LEN / 4,
        Some(DATA_PORT),
        |at| hw.host(at),
        |at, v| host.0[at / 4] = v,
    );
    decode(&host, out);
    let _ = writeln!(out, "sd: reading gio_aon");
    hw.settle();
    dump(out, "gio", GIO_WORDS, None, |at| hw.gio(at / 4), |_, _| {});
    let _ = writeln!(out, "sd: reading the block cfg");
    hw.settle();
    dump(out, "cfg", CFG_LEN / 4, None, |at| hw.cfg(at), |_, _| {});
    let _ = writeln!(out, "sd: done, nothing written");
}

fn decode(host: &Host, out: &mut impl Write) {
    let version = host.word(VERSION) >> 16;
    let spec = match version & 0xff {
        0 => "1.00",
        1 => "2.00",
        2 => "3.00",
        3 => "4.00",
        4 => "4.10",
        5 => "4.20",
        _ => "unknown",
    };
    let _ = writeln!(
        out,
        "sd: specification {spec}, vendor version {:#04x}",
        version >> 8
    );

    let state = host.word(PRESENT_STATE);
    let _ = writeln!(
        out,
        "sd: card inserted {} stable {}, lines DAT {:#x} CMD {}, busy CMD {} DAT {}",
        yes(state, 16),
        yes(state, 17),
        state >> 20 & 0xf,
        state >> 24 & 1,
        yes(state, 0),
        yes(state, 1),
    );

    let control = host.word(HOST_CONTROL);
    let power = control >> 8 & 0xff;
    let voltage = match power >> 1 & 7 {
        7 => "3.3 V",
        6 => "3.0 V",
        5 => "1.8 V",
        _ => "none",
    };
    let _ = writeln!(
        out,
        "sd: bus power {} at {voltage}, width {} bit, high speed {}, DMA select {}",
        if power & 1 != 0 { "on" } else { "off" },
        if control & 1 << 5 != 0 {
            8
        } else if control & 1 << 1 != 0 {
            4
        } else {
            1
        },
        yes(control, 2),
        control >> 3 & 3,
    );

    let second = host.word(HOST_CONTROL_2) >> 16;
    let _ = writeln!(
        out,
        "sd: signalling {}, UHS mode {}, version 4 mode {}, 64-bit addressing on {}",
        if second & 1 << 3 != 0 {
            "1.8 V"
        } else {
            "3.3 V"
        },
        second & 7,
        yes(second, 12),
        yes(second, 13),
    );

    let clock = host.word(CLOCK_CONTROL);
    let _ = writeln!(
        out,
        "sd: clock internal {} stable {} to the card {}, divisor {}",
        yes(clock, 0),
        yes(clock, 1),
        yes(clock, 2),
        clock >> 8 & 0xff | (clock >> 6 & 3) << 8,
    );

    let (low, high) = (host.word(CAPABILITIES), host.word(CAPABILITIES_HIGH));
    let _ = writeln!(out, "sd: capabilities {low:08x} {high:08x}");
    let _ = writeln!(
        out,
        "sd: base clock {} MHz, ADMA2 {}, SDMA {}, high speed {}, block {} bytes",
        low >> 8 & 0xff,
        yes(low, 19),
        yes(low, 22),
        yes(low, 21),
        512 << (low >> 16 & 3),
    );
    let _ = writeln!(
        out,
        "sd: supplies 3.3 V {} 3.0 V {} 1.8 V {}, SDR50 {} SDR104 {} DDR50 {}",
        yes(low, 24),
        yes(low, 25),
        yes(low, 26),
        yes(high, 0),
        yes(high, 1),
        yes(high, 2),
    );
    let _ = writeln!(
        out,
        "sd: 64-bit addresses: version 3 {}, version 4 {}",
        yes(low, 28),
        yes(low, 27),
    );
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use core::cell::RefCell;
    use std::string::String;
    use std::vec::Vec;

    #[derive(Default)]
    struct Model {
        registers: Vec<(usize, u32)>,
        reads: RefCell<Vec<(char, usize)>>,
    }

    impl Hw for Model {
        fn host(&self, offset: usize) -> u32 {
            self.reads.borrow_mut().push(('h', offset));
            self.registers
                .iter()
                .find(|r| r.0 == offset)
                .map_or(0, |r| r.1)
        }

        fn cfg(&self, offset: usize) -> u32 {
            self.reads.borrow_mut().push(('c', offset));
            offset as u32
        }

        fn gio(&self, index: usize) -> u32 {
            self.reads.borrow_mut().push(('g', index));
            !0
        }

        fn settle(&self) {}
    }

    fn printed(model: &Model) -> String {
        let mut out = String::new();
        run(model, &mut out);
        out
    }

    #[test]
    fn every_word_is_read_once_and_the_data_port_never() {
        let model = Model::default();
        let out = printed(&model);
        let reads = model.reads.borrow();
        let of = |block| reads.iter().filter(move |r| r.0 == block).map(|r| r.1);
        let host: Vec<usize> = (0..HOST_LEN)
            .step_by(4)
            .filter(|&a| a != DATA_PORT)
            .collect();
        assert_eq!(of('h').collect::<Vec<_>>(), host);
        assert_eq!(
            of('c').collect::<Vec<_>>(),
            (0..CFG_LEN).step_by(4).collect::<Vec<_>>()
        );
        assert_eq!(
            of('g').collect::<Vec<_>>(),
            (0..GIO_WORDS).collect::<Vec<_>>()
        );
        assert!(out.contains("sd: host 020: -------- 00000000 00000000 00000000\n"));
        assert!(out.contains("sd: cfg 1c0: 000001c0 000001c4 000001c8 000001cc\n"));
        assert!(!out.contains("sd: cfg 1d0"));
        assert!(out.ends_with("sd: done, nothing written\n"));
    }

    #[test]
    fn a_card_left_at_three_volts_reads_so() {
        let model = Model {
            registers: std::vec![
                (PRESENT_STATE, 0x01ff_0000),
                (HOST_CONTROL, 0x0000_0f06),
                (CLOCK_CONTROL, 0x0000_0207),
                (CAPABILITIES, 0x012a_c800),
                (VERSION, 0x0002_0000),
            ],
            ..Model::default()
        };
        let out = printed(&model);
        for line in [
            "sd: specification 3.00, vendor version 0x00",
            "sd: card inserted yes stable yes, lines DAT 0xf CMD 1, busy CMD no DAT no",
            "sd: bus power on at 3.3 V, width 4 bit, high speed yes, DMA select 0",
            "sd: signalling 3.3 V, UHS mode 0, version 4 mode no, 64-bit addressing on no",
            "sd: clock internal yes stable yes to the card yes, divisor 2",
            "sd: base clock 200 MHz, ADMA2 yes, SDMA no, high speed yes, block 2048 bytes",
            "sd: supplies 3.3 V yes 3.0 V no 1.8 V no, SDR50 no SDR104 no DDR50 no",
            "sd: 64-bit addresses: version 3 no, version 4 no",
        ] {
            assert!(out.lines().any(|l| l == line), "{line}\n{out}");
        }
    }

    #[test]
    fn a_card_left_at_low_voltage_and_64_bit_addresses_read_so() {
        let model = Model {
            registers: std::vec![
                (HOST_CONTROL_2, 0x2009_0000),
                (CAPABILITIES, 0x1800_0000),
                (CAPABILITIES_HIGH, 7),
            ],
            ..Model::default()
        };
        let out = printed(&model);
        for line in [
            "sd: signalling 1.8 V, UHS mode 1, version 4 mode no, 64-bit addressing on yes",
            "sd: supplies 3.3 V no 3.0 V no 1.8 V no, SDR50 yes SDR104 yes DDR50 yes",
            "sd: 64-bit addresses: version 3 yes, version 4 yes",
        ] {
            assert!(out.lines().any(|l| l == line), "{line}\n{out}");
        }
    }
}
