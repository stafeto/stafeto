// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The device and configuration descriptors (USB 2.0, 9.6) and the choice of
//! what the host serves: a hub, or up to two HID interfaces of the boot
//! subclass (HID 1.11, 4.2 and 4.3).
//!
//! A configuration is read twice: nine bytes for [`request_length`], then the
//! whole. [`choose`] takes every decision from the second reading alone, so a
//! device that changes its answer between the two gains nothing.

use crate::hid::{KEYBOARD_LEN, MOUSE_LEN};
use crate::{Error, Speed, word};

/// Descriptor types (USB 2.0, table 9-5).
pub const DEVICE: u8 = 1;
pub const CONFIGURATION: u8 = 2;
pub const INTERFACE: u8 = 4;
pub const ENDPOINT: u8 = 5;

/// The lengths of the descriptors (USB 2.0, tables 9-8, 9-10, 9-12, 9-13).
pub const DEVICE_LEN: usize = 18;
pub const CONFIGURATION_LEN: usize = 9;
const INTERFACE_LEN: usize = 9;
const ENDPOINT_LEN: usize = 7;

/// The most bytes of a configuration the host asks for and reads. An
/// interface behind them stays unseen.
pub const CONFIGURATION_MAX: usize = 512;
/// The most HID interfaces of one device the host serves.
pub const INTERFACES: usize = 2;
/// The largest packet of an interrupt endpoint the host takes.
pub const PACKET_MAX: u16 = 64;

/// Class codes: HID 1.11, 4.1 and USB 2.0, 11.23.1.
pub const CLASS_HID: u8 = 3;
pub const CLASS_HUB: u8 = 9;
/// HID 1.11, 4.2 and 4.3.
const SUBCLASS_BOOT: u8 = 1;
const PROTOCOL_KEYBOARD: u8 = 1;
const PROTOCOL_MOUSE: u8 = 2;

/// The device descriptor, the fields the host uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Device {
    pub class: u8,
    pub max_packet0: u8,
    pub vendor: u16,
    pub product: u16,
    pub configurations: u8,
}

/// The largest packet of the control endpoint, from the first eight bytes of
/// the device descriptor (USB 2.0, 5.5.3): 8 at low speed, 64 at high speed,
/// 8, 16, 32 or 64 at full speed.
pub fn max_packet0(bytes: &[u8], speed: Speed) -> Result<u8, Error> {
    let &[length, kind, .., size] = bytes.get(..8).ok_or(Error::Short)? else {
        return Err(Error::Short);
    };
    if kind != DEVICE {
        return Err(Error::Type);
    }
    if usize::from(length) < DEVICE_LEN {
        return Err(Error::Short);
    }
    let fits = match speed {
        Speed::Low => size == 8,
        Speed::Full => matches!(size, 8 | 16 | 32 | 64),
        Speed::High => size == 64,
    };
    if fits { Ok(size) } else { Err(Error::Field) }
}

/// The whole device descriptor.
pub fn device(bytes: &[u8], speed: Speed) -> Result<Device, Error> {
    let d = bytes.get(..DEVICE_LEN).ok_or(Error::Short)?;
    let max_packet0 = max_packet0(d, speed)?;
    let device = Device {
        class: d[4],
        max_packet0,
        vendor: u16::from_le_bytes([d[8], d[9]]),
        product: u16::from_le_bytes([d[10], d[11]]),
        configurations: d[17],
    };
    if device.configurations == 0 {
        return Err(Error::Field);
    }
    Ok(device)
}

/// `wTotalLength` of a configuration from its first nine bytes.
fn total_length(head: &[u8]) -> Result<usize, Error> {
    let head = head.get(..CONFIGURATION_LEN).ok_or(Error::Short)?;
    if head[1] != CONFIGURATION {
        return Err(Error::Type);
    }
    let total = usize::from(word(head, 2).ok_or(Error::Short)?);
    if usize::from(head[0]) < CONFIGURATION_LEN || total < CONFIGURATION_LEN {
        return Err(Error::Short);
    }
    Ok(total)
}

/// The bytes to ask for in the second reading of a configuration: its total
/// length, at most [`CONFIGURATION_MAX`].
pub fn request_length(head: &[u8]) -> Result<u16, Error> {
    Ok(total_length(head)?.min(CONFIGURATION_MAX) as u16)
}

/// An interrupt IN endpoint the host can poll.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint {
    /// `bEndpointAddress`: bit 7 set, the number 1 to 15 in bits 0 to 3, the
    /// reserved bits 4 to 6 clear.
    pub address: u8,
    /// `wMaxPacketSize`, 1 to 64; for a boot interface at least its report.
    pub packet: u16,
    /// `bInterval` as the device gave it: frames at low and full speed, the
    /// exponent of microframes at high speed (USB 2.0, table 9-13).
    pub interval: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Boot {
    Keyboard,
    Mouse,
}

/// A HID interface of the boot subclass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interface {
    pub number: u8,
    pub boot: Boot,
    pub endpoint: Endpoint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Function {
    /// A hub with its status change endpoint (USB 2.0, 11.12.1).
    Hub(Endpoint),
    /// The boot interfaces, in the order of the configuration; the first is
    /// there.
    Hid([Option<Interface>; INTERFACES]),
}

/// What the host serves of a device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Choice {
    /// The argument of SET_CONFIGURATION (USB 2.0, 9.4.7).
    pub configuration: u8,
    pub function: Function,
}

/// The interface whose descriptors the walk is in.
#[derive(Clone, Copy)]
struct Open {
    number: u8,
    class: [u8; 3],
    endpoint: Option<Endpoint>,
    refused: bool,
}

/// The interrupt IN endpoint of a descriptor, when the host can poll it.
fn interrupt_in(d: &[u8], speed: Speed) -> Option<Endpoint> {
    let (address, attributes, packet, interval) = (d[2], d[3], word(d, 4)?, d[6]);
    if address & 0x80 == 0 || attributes & 3 != 3 {
        return None;
    }
    // USB 2.0, 5.7.3: 8 bytes at most at low speed. Bits 12..11, the further
    // transactions of a high-speed endpoint, put a value above PACKET_MAX.
    let limit = match speed {
        Speed::Low => 8,
        Speed::Full | Speed::High => PACKET_MAX,
    };
    let packet_fits = cfg!(feature = "break-endpoint-packet") || (1..=limit).contains(&packet);
    let interval_fits = cfg!(feature = "break-endpoint-interval")
        || match speed {
            Speed::Low | Speed::Full => interval >= 1,
            Speed::High => (1..=16).contains(&interval),
        };
    (packet_fits && interval_fits).then_some(Endpoint {
        address,
        packet,
        interval,
    })
}

/// Puts a finished interface into what the host serves.
fn close(
    open: Option<Open>,
    hub: bool,
    hid: &mut [Option<Interface>; INTERFACES],
    status: &mut Option<Endpoint>,
) {
    let Some(Open {
        number,
        class,
        endpoint: Some(endpoint),
        refused: false,
    }) = open
    else {
        return;
    };
    if hub {
        if class[0] == CLASS_HUB && status.is_none() {
            *status = Some(endpoint);
        }
        return;
    }
    let boot = match class {
        [CLASS_HID, SUBCLASS_BOOT, PROTOCOL_KEYBOARD] => Boot::Keyboard,
        [CLASS_HID, SUBCLASS_BOOT, PROTOCOL_MOUSE] => Boot::Mouse,
        _ => return,
    };
    // A transfer takes one packet: a smaller one would cut every report.
    let report = match boot {
        Boot::Keyboard => KEYBOARD_LEN,
        Boot::Mouse => MOUSE_LEN,
    };
    if usize::from(endpoint.packet) < report && !cfg!(feature = "break-report-room") {
        return;
    }
    if hid.iter().flatten().any(|i| i.number == number) {
        return;
    }
    if let Some(place) = hid.iter_mut().find(|i| i.is_none()) {
        *place = Some(Interface {
            number,
            boot,
            endpoint,
        });
    }
}

/// Reads a configuration and chooses what to serve: the hub interface of a
/// device of the hub class, else the boot interfaces. `bytes` are the bytes
/// that arrived. `Ok(None)`: a sound configuration with nothing to serve.
///
/// Only alternate setting 0 counts. An interface with an endpoint of number 0,
/// of an address with a reserved bit, or of an address another endpoint has,
/// stays unserved, and so does a boot interface whose packet is smaller than
/// its report. A hub at low speed is refused: USB 2.0 has none.
pub fn choose(bytes: &[u8], device_class: u8, speed: Speed) -> Result<Option<Choice>, Error> {
    let total = total_length(bytes)?;
    let hub = device_class == CLASS_HUB;
    if hub && speed == Speed::Low && !cfg!(feature = "break-low-speed-hub") {
        return Err(Error::Field);
    }
    let configuration = bytes[5];
    if configuration == 0 {
        return Err(Error::Field);
    }
    let end = if cfg!(feature = "break-total-trusted") {
        total
    } else {
        total.min(bytes.len()).min(CONFIGURATION_MAX)
    };
    let mut rest = &bytes[..end];
    let mut open: Option<Open> = None;
    let mut hid = [None; INTERFACES];
    let mut status = None;
    // One bit for each endpoint address: 16 numbers, two directions.
    let mut seen = 0u32;
    while let [length, kind, ..] = *rest {
        let length = usize::from(length);
        if length < 2 {
            if cfg!(feature = "break-zero-length") {
                break;
            }
            return Err(Error::Length);
        }
        // A descriptor that crosses the edge ends the walk.
        let Some((d, after)) = rest.split_at_checked(length) else {
            break;
        };
        rest = after;
        match kind {
            INTERFACE => {
                if length < INTERFACE_LEN {
                    return Err(Error::Short);
                }
                close(open.take(), hub, &mut hid, &mut status);
                if d[3] == 0 {
                    open = Some(Open {
                        number: d[2],
                        class: [d[5], d[6], d[7]],
                        endpoint: None,
                        refused: false,
                    });
                }
            }
            ENDPOINT => {
                if length < ENDPOINT_LEN {
                    return Err(Error::Short);
                }
                let Some(interface) = open.as_mut() else {
                    continue;
                };
                let address = d[2];
                let bit = 1u32 << ((address & 0x0f) + if address & 0x80 != 0 { 16 } else { 0 });
                let shared = seen & bit != 0 && !cfg!(feature = "break-endpoint-shared");
                seen |= bit;
                let reserved = address & 0x70 != 0 && !cfg!(feature = "break-endpoint-reserved");
                if shared || reserved || address & 0x0f == 0 {
                    interface.refused = true;
                }
                if interface.endpoint.is_none() {
                    interface.endpoint = interrupt_in(d, speed);
                }
            }
            _ => {}
        }
    }
    close(open, hub, &mut hid, &mut status);
    let function = if hub {
        status.map(Function::Hub)
    } else {
        hid[0].map(|_| Function::Hid(hid))
    };
    Ok(function.map(|function| Choice {
        configuration,
        function,
    }))
}
