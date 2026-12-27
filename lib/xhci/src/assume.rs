// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The rules this driver depends on that no source of its list states: the
//! register header of OpenBSD, FreeBSD's driver and headers and USB 2.0. Each
//! has a name, and the code names it where it depends on it. None has met a
//! controller yet: the first runs on QEMU and on a board are to test them.

/// A Supported Protocol capability (identifier 2) holds the major revision in
/// bits 31:24 of its first word and, in its third word, the first root port
/// number in bits 7:0 and the count of ports in bits 15:8.
pub const PROTOCOL_PORT_RANGE: u32 = 0x08;

/// The route string of a slot context holds the port of the hub next to the
/// root port in its lowest four bits, and the root port number goes into its
/// own field. FreeBSD builds it this way; a hub port above 15 cannot be named.
pub const ROUTE_LOWEST_NEAREST_ROOT: u32 = 4;

/// An interrupt endpoint's interval field is the exponent of a period in
/// units of 125 microseconds: `bInterval - 1` at high speed, and 3 more than
/// the exponent of the milliseconds at low and full speed.
pub const INTERVAL_EXPONENT_OF_MICROFRAMES: u8 = 3;

/// The controller takes the input context of Configure Endpoint as the whole
/// truth for the fields of the slot context it flags, the hub bit, the number
/// of ports and the TT think time among them.
pub const HUB_FIELDS_BY_CONFIGURE: () = ();

/// Writing Command Abort stops a command the controller hangs on: the running
/// bit of the command ring control register falls within [`ABORT_MS`], and the
/// ring takes a new base address after that. FreeBSD waits 250 ms and then
/// writes the base again.
pub const ABORT_STOPS_THE_RING: () = ();
/// A command that was aborted changed nothing: an aborted Enable Slot holds no
/// slot.
pub const AN_ABORTED_COMMAND_DOES_NOTHING: () = ();
/// The longest wait for the running bit to fall.
pub const ABORT_MS: u64 = 1000;

/// A Stop Endpoint of an endpoint that is halted or stopped already completes
/// with Context State Error and changes nothing.
pub const STOP_OF_A_STOPPED_ENDPOINT_IS_HARMLESS: () = ();

/// Disable Slot ends every transfer of the slot: after its success the
/// controller touches neither the device context nor the rings of the slot.
pub const DISABLE_SLOT_FREES_THE_MEMORY: () = ();

/// A short answer to the data stage of a control transfer is followed by the
/// status stage on the same ring without a doorbell of its own.
pub const STATUS_FOLLOWS_A_SHORT_DATA_STAGE: () = ();

/// An interrupt of the controller is a pulse: it comes again for new events
/// only after the handler wrote the dequeue pointer with the busy bit set to
/// be cleared.
pub const EVENT_BUSY_HOLDS_THE_INTERRUPT: () = ();

/// The host controller error bit and the host system error bit of the status
/// register may wait for the heartbeat: a controller that set one does no harm
/// before the driver reads it, so the interrupt path reads no register.
pub const ERRORS_WAIT_FOR_THE_HEARTBEAT: () = ();

/// The names, for the test that each is used.
#[cfg(test)]
pub(crate) const NAMES: [&str; 12] = [
    "PROTOCOL_PORT_RANGE",
    "ROUTE_LOWEST_NEAREST_ROOT",
    "INTERVAL_EXPONENT_OF_MICROFRAMES",
    "HUB_FIELDS_BY_CONFIGURE",
    "ABORT_STOPS_THE_RING",
    "ABORT_MS",
    "AN_ABORTED_COMMAND_DOES_NOTHING",
    "STOP_OF_A_STOPPED_ENDPOINT_IS_HARMLESS",
    "DISABLE_SLOT_FREES_THE_MEMORY",
    "STATUS_FOLLOWS_A_SHORT_DATA_STAGE",
    "EVENT_BUSY_HOLDS_THE_INTERRUPT",
    "ERRORS_WAIT_FOR_THE_HEARTBEAT",
];
