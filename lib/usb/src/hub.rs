// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What a hub tells (USB 2.0, chapter 11): its descriptor, the status of a
//! port, the status change bitmap; and the route to a device behind hubs.

use crate::{Error, Speed, word};

/// The type of the hub descriptor (USB 2.0, table 11-13).
pub const HUB: u8 = 0x29;
/// The bytes of the hub descriptor up to the bitmaps of the ports.
const HUB_LEN: usize = 7;
/// The most ports of a hub the host serves: a port takes four bits of a route.
pub const PORTS: u8 = 15;
/// The most hubs between a root port and a device (USB 2.0, 4.1.1).
pub const HUBS: u8 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hub {
    /// Ports the host serves, 1 to [`PORTS`].
    pub ports: u8,
    /// Power is switched port by port.
    pub port_power: bool,
    /// The TT think time field, 0 to 3: 8 to 32 full-speed bit times.
    pub think_time: u8,
    /// The wait after power to a port, 100 to 510 ms (`bPwrOn2PwrGood`).
    pub power_good_ms: u16,
}

impl Hub {
    /// The bytes of the status change bitmap: bit 0 and one bit a port.
    pub fn status_bytes(self) -> u16 {
        u16::from(self.ports) / 8 + 1
    }
}

/// The hub descriptor from the bytes that arrived.
pub fn hub(bytes: &[u8]) -> Result<Hub, Error> {
    let d = bytes.get(..HUB_LEN).ok_or(Error::Short)?;
    if d[1] != HUB {
        return Err(Error::Type);
    }
    if usize::from(d[0]) < HUB_LEN {
        return Err(Error::Short);
    }
    let ports = if cfg!(feature = "break-hub-ports") {
        d[2]
    } else {
        d[2].min(PORTS)
    };
    if ports == 0 {
        return Err(Error::Field);
    }
    let characteristics = word(d, 3).ok_or(Error::Short)?;
    Ok(Hub {
        ports,
        port_power: characteristics & 3 == 1,
        think_time: ((characteristics >> 5) & 3) as u8,
        power_good_ms: (u16::from(d[5]) * 2).max(100),
    })
}

/// The answer of GetPortStatus (USB 2.0, 11.24.2.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortStatus {
    /// `wPortStatus`, table 11-21.
    pub status: u16,
    /// `wPortChange`, table 11-22: the bits to clear.
    pub change: u16,
}

impl PortStatus {
    pub fn read(bytes: &[u8]) -> Result<PortStatus, Error> {
        match (word(bytes, 0), word(bytes, 2)) {
            (Some(status), Some(change)) => Ok(PortStatus {
                status,
                change: change & 0x1f,
            }),
            _ => Err(Error::Short),
        }
    }

    pub fn connected(self) -> bool {
        self.status & 1 != 0
    }
    pub fn enabled(self) -> bool {
        self.status & 2 != 0
    }
    pub fn over_current(self) -> bool {
        self.status & 8 != 0
    }
    pub fn in_reset(self) -> bool {
        self.status & 0x10 != 0
    }
    pub fn powered(self) -> bool {
        self.status & 0x100 != 0
    }
    /// The speed of the device on a port of a hub that runs at `hub`; it
    /// holds once the port is enabled. Refused: both speed bits, and a
    /// high-speed device behind a hub below high speed (USB 2.0, 11.8.2).
    pub fn speed(self, hub: Speed) -> Result<Speed, Error> {
        if cfg!(feature = "break-port-speed") {
            return Ok(match self.status & 0x600 {
                0 => Speed::Full,
                0x400 => Speed::High,
                _ => Speed::Low,
            });
        }
        match (self.status & 0x200 != 0, self.status & 0x400 != 0) {
            (false, false) => Ok(Speed::Full),
            (true, false) => Ok(Speed::Low),
            (false, true) if hub == Speed::High => Ok(Speed::High),
            _ => Err(Error::Field),
        }
    }
}

/// The answer of GetHubStatus (USB 2.0, 11.24.2.6): the hub itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HubStatus {
    /// `wHubStatus`, table 11-19.
    pub status: u16,
    /// `wHubChange`, table 11-20: the bits to clear.
    pub change: u16,
}

impl HubStatus {
    pub fn read(bytes: &[u8]) -> Result<HubStatus, Error> {
        match (word(bytes, 0), word(bytes, 2)) {
            (Some(status), Some(change)) => Ok(HubStatus {
                status,
                change: change & 3,
            }),
            _ => Err(Error::Short),
        }
    }

    pub fn power_lost(self) -> bool {
        self.status & 1 != 0
    }
    pub fn over_current(self) -> bool {
        self.status & 2 != 0
    }
}

/// Whether the status change bitmap names the hub itself (bit 0): the host
/// then reads [`HubStatus`] and clears its changes, or the hub repeats the bit
/// at every poll.
pub fn hub_changed(bytes: &[u8]) -> bool {
    !cfg!(feature = "break-hub-change") && bytes.first().is_some_and(|b| b & 1 != 0)
}

/// The ports the status change endpoint names, a bit for each port number:
/// bit 0 (the hub itself, [`hub_changed`]) and the ports the hub lacks are
/// left out (USB 2.0, 11.12.4). An endpoint with a packet below
/// [`Hub::status_bytes`] cannot name the last ports: the host refuses such a
/// hub.
pub fn changed_ports(bytes: &[u8], ports: u8) -> u16 {
    let low = bytes.first().copied().unwrap_or(0);
    let high = bytes.get(1).copied().unwrap_or(0);
    let mask = ((2u32 << ports.min(PORTS)) - 2) as u16;
    u16::from_le_bytes([low, high]) & mask
}

/// The way from a root port to a device: four bits of port number for each
/// hub, the hub next to the root port in the lowest (the route string of a
/// USB 3 host controller).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Route {
    pub string: u32,
    pub hubs: u8,
}

impl Route {
    /// The route to the device on `port` of the hub this route leads to.
    /// `None`: the port number is out of range, or the chain of hubs is at its
    /// limit. A hub found at a route with `hubs == HUBS` is a sixth hub: the
    /// host refuses it.
    pub fn child(self, port: u8) -> Option<Route> {
        let limit = if cfg!(feature = "break-route-depth") {
            8
        } else {
            HUBS
        };
        if port == 0 || port > PORTS || self.hubs >= limit {
            return None;
        }
        Some(Route {
            string: self.string | u32::from(port) << (4 * u32::from(self.hubs)),
            hubs: self.hubs + 1,
        })
    }
}
