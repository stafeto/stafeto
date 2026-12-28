// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The input service over USB: one or two xHCI controllers, their keyboards
//! and mice of the HID boot protocol, directly and behind hubs, under the name
//! `input` with the protocol of `proto_input`, the same as the Virtio driver:
//! one session of focus (`input-focus`), GRANT, REVOKE and READ.
//!
//! The controllers are driven by `lib/xhci`, which never waits: an interrupt
//! of a controller takes some events, and one timer of the service's own
//! channel comes at the next time a controller asks for. A step that leaves
//! events in a ring notifies the service itself and keeps the line closed, so
//! the requests of the clients go between the steps.
//!
//! Init gives the service the DMA object `dma` (one part a controller,
//! uncached) with its physical address first in the own arguments, then the
//! count of controllers, the value of `CAPLENGTH` and the offset of each
//! controller's registers (`usb_input::Plan`); the window `usb` of the
//! registers and a binding `irq0`, `irq1` a controller. The controllers master
//! the bus with no SMMU, so the service is in the trusted base: init stops
//! each controller and clears its bus mastering before the object goes, and
//! keeps the object when the stop is not confirmed.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

#[cfg(target_os = "none")]
mod program;

#[cfg(not(target_os = "none"))]
fn main() {}
