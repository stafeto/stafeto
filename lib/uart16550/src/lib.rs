// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A 16550 with FIFOs of 32 bytes and automatic flow control: the port between the
//! BCM2712 and the Bluetooth chip of a Raspberry Pi 5 (stafeto#1929). The device tree of
//! the board gives the reference clock (96 MHz), the FIFOs and the flow control; the
//! registers are those of a 16550, four bytes apart, which is the business of the [`Bus`].
//!
//! The driver polls nothing and waits nowhere. The port can raise the interrupt of the
//! receive timeout with an empty FIFO, and the line stays up until the receive register is
//! read: [`Port::interrupt`] then drops RTS and asks its caller for a timer of a few
//! characters, after which [`Port::end_empty_timeout`] looks again and reads the register
//! once. A byte that lands between that last look and the read is lost with no trace in the
//! line status.
//!
//! A byte lost on the wire leaves the packet stream of the chip with no boundary to find
//! again. Reading the line status clears its error bits, so the port keeps the fault of the
//! first one: every later [`Port::receive`] and [`Port::interrupt`] returns it, until
//! [`Port::set_up`] takes the port over again after a reset of the chip.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

#[cfg(any(test, feature = "model"))]
extern crate alloc;

#[cfg(any(test, feature = "model"))]
pub mod model;
#[cfg(test)]
mod tests;

/// The reference clock of the port, in Hz.
pub const CLOCK_HZ: u32 = 96_000_000;
/// The depth of the FIFO of each direction.
pub const FIFO: usize = 32;

/// The registers by their numbers: the place of a register is its number times the stride.
pub mod regs {
    /// Receive and transmit; the low byte of the divisor while `LCR_DLAB` is set.
    pub const DATA: usize = 0;
    /// Interrupt enable; the high byte of the divisor while `LCR_DLAB` is set.
    pub const IER: usize = 1;
    /// Interrupt identity on a read, FIFO control on a write.
    pub const IIR_FCR: usize = 2;
    pub const LCR: usize = 3;
    pub const MCR: usize = 4;
    pub const LSR: usize = 5;
    pub const MSR: usize = 6;

    pub const IER_RECEIVE: u32 = 1 << 0;
    pub const IER_TRANSMIT: u32 = 1 << 1;
    pub const IER_LINE: u32 = 1 << 2;
    /// FIFOs on, both cleared, the receive trigger at 16 of 32.
    pub const FCR_SETUP: u32 = 0x87;
    /// Both FIFOs cleared.
    pub const FCR_CLEAR: u32 = 0x07;
    pub const IIR_MASK: u32 = 0x0f;
    pub const IIR_NONE: u32 = 0x01;
    pub const IIR_MODEM: u32 = 0x00;
    pub const IIR_TRANSMIT: u32 = 0x02;
    pub const IIR_RECEIVE: u32 = 0x04;
    pub const IIR_LINE: u32 = 0x06;
    pub const IIR_TIMEOUT: u32 = 0x0c;
    /// Eight bits, no parity, one stop bit.
    pub const LCR_8N1: u32 = 0x03;
    pub const LCR_DLAB: u32 = 0x80;
    pub const MCR_RTS: u32 = 1 << 1;
    /// Automatic flow control: the port drops RTS while its receive FIFO fills and sends
    /// only while CTS is up.
    pub const MCR_AFE: u32 = 1 << 5;
    pub const LSR_DATA: u32 = 1 << 0;
    pub const LSR_OVERRUN: u32 = 1 << 1;
    pub const LSR_PARITY: u32 = 1 << 2;
    pub const LSR_FRAMING: u32 = 1 << 3;
    pub const LSR_BREAK: u32 = 1 << 4;
    /// The transmit FIFO is empty.
    pub const LSR_ROOM: u32 = 1 << 5;
    /// The transmit FIFO and the shift register are empty.
    pub const LSR_IDLE: u32 = 1 << 6;
    pub const MSR_CTS: u32 = 1 << 4;
}

use regs::*;

/// The access to the registers.
pub trait Bus {
    fn read(&mut self, reg: usize) -> u32;
    fn write(&mut self, reg: usize, value: u32);
}

/// The divisor that gives `baud`, or None where the nearest one is off by more than 3 %.
pub fn divisor(baud: u32) -> Option<u16> {
    let step = 16 * u64::from(baud);
    if step == 0 {
        return None;
    }
    let divisor = (u64::from(CLOCK_HZ) + step / 2) / step;
    let divisor = u16::try_from(divisor).ok().filter(|&d| d != 0)?;
    let actual = CLOCK_HZ / (16 * u32::from(divisor));
    (u64::from(actual.abs_diff(baud)) * 100 <= u64::from(baud) * 3).then_some(divisor)
}

/// The errors of the line counted since the port was made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Errors {
    pub overrun: u32,
    pub parity: u32,
    pub framing: u32,
    pub breaks: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The line status showed an error; [`Port::errors`] holds the counts.
    Line,
    /// No divisor gives this speed.
    Speed,
    /// Bytes are still on their way out.
    Busy,
    /// The interrupt named a cause the port does not have.
    Cause(u32),
}

/// A register that does not hold what [`Port::set_up`] wrote: its name, what it should hold
/// and what it holds, over the bits the port defines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mismatch {
    pub register: &'static str,
    pub wanted: u32,
    pub held: u32,
}

/// What an interrupt brought.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Serviced {
    /// The bytes put at the start of the buffer.
    pub received: usize,
    /// The transmit FIFO is empty.
    pub room: bool,
    /// The port named no cause, though the caller saw its line up.
    pub none: bool,
    /// A timeout with nothing received: RTS is down, the caller keeps the interrupt masked
    /// and calls [`Port::end_empty_timeout`] after this many ns.
    pub empty_timeout: Option<u64>,
}

pub struct Port<B: Bus> {
    bus: B,
    baud: u32,
    mcr: u32,
    ier: u32,
    errors: Errors,
    /// An error of the line was seen since the port was set up.
    failed: bool,
    /// RTS is down for an empty timeout.
    waiting: bool,
    empty_timeouts: u32,
}

impl<B: Bus> Port<B> {
    pub fn new(bus: B) -> Port<B> {
        Port {
            bus,
            baud: 0,
            mcr: 0,
            ier: 0,
            errors: Errors::default(),
            failed: false,
            waiting: false,
            empty_timeouts: 0,
        }
    }

    pub fn bus(&mut self) -> &mut B {
        &mut self.bus
    }

    pub fn errors(&self) -> Errors {
        self.errors
    }

    /// The receive timeouts the port raised with nothing to receive.
    pub fn empty_timeouts(&self) -> u32 {
        self.empty_timeouts
    }

    /// Takes the port over: the speed, 8N1, clear FIFOs, flow control, and the interrupts
    /// of reception and of line errors. RTS is down until the port is ready, and what the
    /// line and modem status held from before is thrown away.
    pub fn set_up(&mut self, baud: u32) -> Result<(), Fault> {
        let divisor = divisor(baud).ok_or(Fault::Speed)?;
        self.bus.write(IER, 0);
        self.bus.write(MCR, 0);
        self.divide(divisor, baud);
        self.bus.write(IIR_FCR, FCR_SETUP);
        for stale in [LSR, DATA, MSR] {
            self.bus.read(stale);
        }
        self.failed = false;
        self.waiting = false;
        let flow = if cfg!(feature = "break-uart-no-afe") {
            0
        } else {
            MCR_AFE
        };
        self.mcr = MCR_RTS | flow;
        self.bus.write(MCR, self.mcr);
        self.ier = IER_RECEIVE | IER_LINE;
        self.bus.write(IER, self.ier);
        Ok(())
    }

    /// Reads back what [`Port::set_up`] wrote: the divisor, the format, RTS with the flow
    /// control, and the interrupts of reception, of transmission and of the line.
    /// Gives what each register held: DLL, DLM, LCR, MCR and IER.
    pub fn read_back(&mut self) -> Result<[u32; 5], Mismatch> {
        let divisor = u32::from(divisor(self.baud).unwrap_or(0));
        let lcr = self.bus.read(LCR);
        // The divisor shares its place with DATA and IER; no interrupt reads DATA between.
        self.bus.write(IER, 0);
        self.bus.write(LCR, LCR_DLAB | LCR_8N1);
        let dll = self.bus.read(DATA);
        let dlm = self.bus.read(IER);
        self.bus.write(LCR, LCR_8N1);
        self.bus.write(IER, self.ier);
        let mcr = self.bus.read(MCR);
        let ier = self.bus.read(IER);
        for (register, mask, wanted, held) in [
            ("DLL", 0xff, divisor & 0xff, dll),
            ("DLM", 0xff, divisor >> 8, dlm),
            ("LCR", 0x03, LCR_8N1, lcr),
            ("MCR", MCR_AFE | MCR_RTS, self.mcr, mcr),
            ("IER", IER_RECEIVE | IER_LINE, self.ier, ier),
        ] {
            if held & mask != wanted & mask && !cfg!(feature = "break-uart-no-readback") {
                return Err(Mismatch {
                    register,
                    wanted: wanted & mask,
                    held: held & mask,
                });
            }
        }
        Ok([dll, dlm, lcr, mcr, ier])
    }

    /// Takes the port out of use: no interrupt, RTS down, the FIFOs clear.
    pub fn off(&mut self) {
        self.bus.write(IER, 0);
        self.bus.write(MCR, 0);
        self.bus.write(IIR_FCR, FCR_CLEAR);
        self.ier = 0;
        self.mcr = 0;
        self.waiting = false;
    }

    /// The registers of the line, the interrupt identity first, for a report of a fault.
    pub fn state(&mut self) -> [u32; 3] {
        [
            self.bus.read(IIR_FCR),
            self.line_status(),
            self.bus.read(MSR),
        ]
    }

    /// Whether an error of the line was seen since the port was set up.
    pub fn failed(&self) -> bool {
        self.failed
    }

    /// The modem status.
    pub fn msr(&mut self) -> u32 {
        self.bus.read(MSR)
    }

    /// Changes the speed of a port that is set up, with RTS down for the change. The chip
    /// moves to a new speed after it has answered the command that asks for it (0xFC18): call
    /// this after that answer, and let the chip settle for a moment before sending.
    pub fn set_speed(&mut self, baud: u32) -> Result<(), Fault> {
        let divisor = divisor(baud).ok_or(Fault::Speed)?;
        if self.line_status() & LSR_IDLE == 0 {
            return Err(Fault::Busy);
        }
        self.bus.write(MCR, self.mcr & !MCR_RTS);
        // The divisor shares its place with IER.
        self.bus.write(IER, 0);
        self.divide(divisor, baud);
        self.bus.write(IER, self.ier);
        self.bus.write(MCR, self.mcr);
        Ok(())
    }

    fn divide(&mut self, divisor: u16, baud: u32) {
        self.baud = baud;
        self.bus.write(LCR, LCR_DLAB | LCR_8N1);
        self.bus.write(DATA, u32::from(divisor & 0xff));
        self.bus.write(IER, u32::from(divisor >> 8));
        self.bus.write(LCR, LCR_8N1);
    }

    /// Whether the other end takes bytes (it holds its RTS down on the wire).
    pub fn cts(&mut self) -> bool {
        self.bus.read(MSR) & MSR_CTS != 0
    }

    /// Whether every byte given to [`Port::send`] has left the port.
    pub fn idle(&mut self) -> bool {
        self.line_status() & LSR_IDLE != 0
    }

    /// Reading the line status clears its error bits, so each read counts them.
    fn line_status(&mut self) -> u32 {
        let lsr = self.bus.read(LSR);
        for (bit, count) in [
            (LSR_OVERRUN, &mut self.errors.overrun),
            (LSR_PARITY, &mut self.errors.parity),
            (LSR_FRAMING, &mut self.errors.framing),
            (LSR_BREAK, &mut self.errors.breaks),
        ] {
            if lsr & bit != 0 {
                *count = count.saturating_add(1);
                self.failed = !cfg!(feature = "break-uart-line-forgotten");
            }
        }
        lsr
    }

    /// Puts the start of `bytes` into an empty transmit FIFO and says how many went in.
    pub fn send(&mut self, bytes: &[u8]) -> usize {
        if bytes.is_empty() || self.line_status() & LSR_ROOM == 0 {
            return 0;
        }
        let n = bytes.len().min(FIFO);
        for &byte in &bytes[..n] {
            self.bus.write(DATA, u32::from(byte));
        }
        n
    }

    /// Asks for an interrupt when the transmit FIFO empties, or stops asking.
    pub fn want_room(&mut self, want: bool) {
        self.ier = if want {
            self.ier | IER_TRANSMIT
        } else {
            self.ier & !IER_TRANSMIT
        };
        self.bus.write(IER, self.ier);
    }

    /// Takes what the FIFO holds, up to the length of `buf`. Bytes that stay keep the
    /// interrupt up.
    pub fn receive(&mut self, buf: &mut [u8]) -> Result<usize, Fault> {
        let before = self.errors;
        let mut n = 0;
        while n < buf.len() {
            let lsr = self.line_status();
            if self.failed || self.errors != before {
                return Err(Fault::Line);
            }
            if lsr & LSR_DATA == 0 {
                break;
            }
            buf[n] = self.bus.read(DATA) as u8;
            n += 1;
        }
        Ok(n)
    }

    /// Serves the interrupt of the port.
    pub fn interrupt(&mut self, buf: &mut [u8]) -> Result<Serviced, Fault> {
        // The status that showed an error may have been read on the way to a send, and the
        // interrupt of the line went with it.
        if self.failed {
            return Err(Fault::Line);
        }
        let cause = self.bus.read(IIR_FCR) & IIR_MASK;
        match cause {
            IIR_NONE => {
                return Ok(Serviced {
                    none: true,
                    ..Serviced::default()
                });
            }
            IIR_MODEM | IIR_TRANSMIT | IIR_RECEIVE | IIR_LINE | IIR_TIMEOUT => {}
            other => return Err(Fault::Cause(other)),
        }
        if cause == IIR_MODEM {
            self.bus.read(MSR);
        }
        let empty_timeout = if cause == IIR_TIMEOUT && !cfg!(feature = "break-uart-false-timeout") {
            self.begin_empty_timeout()
        } else {
            None
        };
        Ok(Serviced {
            received: if empty_timeout.is_some() {
                0
            } else {
                self.receive(buf)?
            },
            room: cause == IIR_TRANSMIT,
            none: false,
            empty_timeout,
        })
    }

    /// Drops RTS for a timeout with an empty FIFO and says how long to wait.
    fn begin_empty_timeout(&mut self) -> Option<u64> {
        if self.line_status() & LSR_DATA != 0 {
            return None;
        }
        self.waiting = true;
        self.bus.write(MCR, self.mcr & !MCR_RTS);
        // Four characters of ten bits.
        Some(40 * 1_000_000_000 / u64::from(self.baud.max(1)))
    }

    /// The end of the wait of an empty timeout: a FIFO that is still empty is read once,
    /// which ends the timeout, and RTS goes up again.
    pub fn end_empty_timeout(&mut self) {
        if !core::mem::take(&mut self.waiting) {
            return;
        }
        if self.line_status() & LSR_DATA == 0 {
            self.bus.read(DATA);
            self.empty_timeouts = self.empty_timeouts.saturating_add(1);
        }
        self.bus.write(MCR, self.mcr);
    }
}
