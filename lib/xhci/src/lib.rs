// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The smallest part of an xHCI host controller that serves keyboards and
//! mice of the HID boot protocol, directly and behind hubs: one command
//! ring, one event ring, a control endpoint and at most two interrupt
//! endpoints a device, tables of fixed size.
//!
//! [`Host`] holds what the driver knows. It reaches the registers and the DMA
//! object through [`Hw`], takes the time as an argument in milliseconds and
//! never waits: the caller calls [`Host::interrupt`] on an interrupt and
//! [`Host::timer`] when [`Host::deadline`] comes, and gets what the devices
//! say through [`Sink`]. What the descriptors say is read by `lib/usb`.
//!
//! Sources: the register header of OpenBSD (`sys/dev/usb/xhcireg.h`,
//! BSD-2-Clause), FreeBSD's driver and headers
//! (`sys/dev/usb/controller/xhci.c`, `xhci.h`, `xhcireg.h`, BSD-2-Clause,
//! Copyright (c) 2010-2022 Hans Petter Selasky) for the order of the steps,
//! USB 2.0 for the requests. No text of them is taken over. The rules none of
//! them states are in [`assume`].

#![cfg_attr(not(any(test, feature = "model")), no_std)]
#![forbid(unsafe_code)]

pub mod assume;
mod host;
mod jobs;
pub mod layout;
#[cfg(any(test, feature = "model"))]
pub mod model;
pub mod regs;
pub mod ring;
#[cfg(test)]
mod tests;

pub use host::Host;
pub use usb::descriptor::Boot;

/// The barriers the driver needs around the DMA object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Barrier {
    /// Writes of memory before the writes after it (`dmb oshst`).
    Publish,
    /// Reads of memory before the reads after it (`dmb oshld`).
    Consume,
    /// Writes of memory before a write of a register (`dsb st`).
    Doorbell,
}

/// The registers of one controller and its DMA object of
/// [`layout::OBJECT`] bytes. Offsets are bytes, words are 32 bits.
pub trait Hw {
    fn read(&mut self, offset: u32) -> u32;
    fn write(&mut self, offset: u32, value: u32);
    fn mem_read(&self, at: u32) -> u32;
    fn mem_write(&mut self, at: u32, value: u32);
    fn barrier(&mut self, barrier: Barrier);
    /// Zeroes `len` bytes of the object from `at`, both multiples of 4. A
    /// caller with a faster way than a word at a time overrides it: rings and
    /// contexts are pages, and a step of the driver has a bound.
    fn clear(&mut self, at: u32, len: u32) {
        for word in 0..len / 4 {
            self.mem_write(at + word * 4, 0);
        }
    }
    /// The address the controller uses for byte `at` of the object.
    fn address(&self, at: u32) -> u64;
}

/// The most devices of one controller, hubs included.
pub const DEVICES: usize = 8;

/// What is worth a line of the journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Note {
    /// A sound device with nothing the host serves; its port stays quiet.
    Unserved {
        vendor: u16,
        product: u16,
        class: u8,
    },
    /// A device gave bytes the specification excludes.
    Refused(usb::Error),
    /// An attempt to make out a device failed, with the completion code of
    /// the step, 0 for a limit of time.
    Failed {
        port: u8,
        code: u8,
    },
    /// Three attempts failed: the port waits for the device to leave.
    Closed {
        port: u8,
    },
    /// Too many connects in ten seconds: the port is left alone for thirty.
    Muted {
        port: u8,
    },
    OverCurrent {
        port: u8,
    },
    /// No room: all device places are taken, or one root port has its share.
    Full {
        port: u8,
    },
    /// A slot could not be disabled: its memory is kept until the controller
    /// is reset.
    SlotKept,
    /// The interrupt is missing: the events are polled.
    Polling,
    /// The controller is reset.
    Reset,
    /// The controller cannot be served; the service gives up.
    Dead(Fatal),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fatal {
    /// A capability the driver requires is missing.
    Capability,
    /// The controller did not stop, reset or run in its limit of time.
    NoAnswer,
    /// The fourth reset within a minute.
    TooManyResets,
}

/// What the devices say. A device is a number below [`DEVICES`], its
/// interfaces 0 and 1.
pub trait Sink {
    fn attached(&mut self, device: u8, interface: u8, boot: Boot);
    fn report(&mut self, device: u8, interface: u8, bytes: &[u8]);
    /// The device left or is reset: what it held down goes up.
    fn detached(&mut self, device: u8);
    fn note(&mut self, note: Note);
}
