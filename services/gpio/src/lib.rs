// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The pins of the 40-pin header for programs (stafeto#1774): who holds which pin, what a request
//! may name, and the events of each holder. The bank itself is `lib/gpio-bank`; the program
//! (`main.rs`) maps it and speaks `proto/gpio`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use gpio_bank::{ALL, Bank, Bus, Edges, PINS, Pull, Refused};
use proto_gpio::{
    BUSY, DEVICE, Event, FOREIGN, FULL, INVALID, NO_EDGES, NOT_CONFIGURED, RING, Setup, code,
};
use proto_wire::Status;

pub mod file;

/// The sessions of pins at once.
pub const HOLDERS: usize = 8;
/// The labels of the sessions of pins: `HOLDER` and the place above it. A label is given again only
/// after its session is gone.
pub const HOLDER: u64 = 1 << 32;

/// The label of the session at `place`.
pub const fn label(place: usize) -> u64 {
    HOLDER + place as u64
}

/// The place of the session of pins with `label`.
pub fn place(label: u64) -> Option<usize> {
    let place = label.checked_sub(HOLDER)? as usize;
    (place < HOLDERS).then_some(place)
}

/// The events a holder has not read.
#[derive(Clone, Copy, Debug)]
struct Ring {
    events: [Event; RING],
    first: usize,
    count: usize,
    lost: bool,
}

impl Ring {
    const EMPTY: Ring = Ring {
        events: [Event {
            time_ns: 0,
            rises: 0,
            falls: 0,
            levels: 0,
        }; RING],
        first: 0,
        count: 0,
        lost: false,
    };

    fn push(&mut self, event: Event) {
        if self.count == RING {
            self.first = (self.first + 1) % RING;
            self.count -= 1;
            self.lost = true;
        }
        self.events[(self.first + self.count) % RING] = event;
        self.count += 1;
    }
}

#[derive(Clone, Copy, Debug)]
struct Holder {
    pins: u32,
    ring: Ring,
}

/// Whether a process with these effective identifiers may open pins: root and the group of the pins.
pub fn may_open(euid: u32, egid: u32, groups: &[u32]) -> bool {
    euid == 0 || egid == proto_gpio::GROUP || groups.contains(&proto_gpio::GROUP)
}

/// The bank and its holders.
pub struct Pins {
    bank: Bank,
    holders: [Option<Holder>; HOLDERS],
    /// The interrupt of the bank works.
    edges: bool,
}

fn device(refused: Refused) -> Status {
    let _ = refused;
    code(DEVICE)
}

impl Pins {
    pub fn new(bank: Bank, edges: bool) -> Pins {
        Pins {
            bank,
            holders: [None; HOLDERS],
            edges,
        }
    }

    /// The interrupt does not come: WATCH is refused from here on.
    pub fn no_edges(&mut self) {
        self.edges = false;
    }

    pub fn bank(&mut self) -> &mut Bank {
        &mut self.bank
    }

    /// OPEN: the place of a new session that holds `pins`.
    pub fn open(&mut self, pins: u32) -> Result<usize, Status> {
        if pins == 0 || pins & !ALL != 0 {
            return Err(code(INVALID));
        }
        if pins & !self.bank.config().pins() != 0 {
            return Err(code(NOT_CONFIGURED));
        }
        if self.holders.iter().flatten().any(|h| h.pins & pins != 0) {
            return Err(code(BUSY));
        }
        let place = self
            .holders
            .iter()
            .position(Option::is_none)
            .ok_or(code(FULL))?;
        self.holders[place] = Some(Holder {
            pins,
            ring: Ring::EMPTY,
        });
        Ok(place)
    }

    /// The pins of the session at `place`, when they hold all of `named`.
    fn held(&self, place: usize, named: u32) -> Result<u32, Status> {
        let holder = self
            .holders
            .get(place)
            .and_then(Option::as_ref)
            .ok_or(code(FOREIGN))?;
        if named & !holder.pins != 0 && !cfg!(feature = "break-gpio-foreign-pin") {
            return Err(code(FOREIGN));
        }
        Ok(holder.pins)
    }

    pub fn setup(&mut self, bus: &mut impl Bus, place: usize, setup: Setup) -> Result<(), Status> {
        self.held(place, setup.pins)?;
        let config = *self.bank.config();
        let given = if setup.output {
            config.outputs
        } else {
            config.inputs
        };
        if setup.pins == 0 {
            return Err(code(INVALID));
        }
        if setup.pins & !given != 0 {
            return Err(code(NOT_CONFIGURED));
        }
        let pull = match setup.pull {
            proto_gpio::Pull::None => Some(Pull::None),
            proto_gpio::Pull::Down => Some(Pull::Down),
            proto_gpio::Pull::Up => Some(Pull::Up),
            proto_gpio::Pull::Configured => None,
        };
        let bank = &mut self.bank;
        if setup.output {
            bank.drive(bus, setup.pins, setup.levels, pull)
        } else {
            bank.listen(bus, setup.pins, pull)
        }
        .map_err(device)
    }

    pub fn write(
        &mut self,
        bus: &mut impl Bus,
        place: usize,
        pins: u32,
        levels: u32,
    ) -> Result<(), Status> {
        self.held(place, pins)?;
        // A pin that drives nothing takes no level: the next SETUP gives its own.
        if pins & !self.bank.driven() != 0 {
            return Err(code(INVALID));
        }
        self.bank.write(bus, pins, levels);
        Ok(())
    }

    pub fn read(&self, bus: &mut impl Bus, place: usize) -> Result<u32, Status> {
        let pins = self.held(place, 0)?;
        Ok(self.bank.read(bus) & pins)
    }

    /// EXCHANGE: `write`, and the levels after it.
    pub fn exchange(
        &mut self,
        bus: &mut impl Bus,
        place: usize,
        pins: u32,
        levels: u32,
    ) -> Result<u32, Status> {
        self.write(bus, place, pins, levels)?;
        let held = self.held(place, 0)?;
        Ok(self.bank.read_after_write(bus) & held)
    }

    pub fn watch(
        &mut self,
        bus: &mut impl Bus,
        place: usize,
        rises: u32,
        falls: u32,
    ) -> Result<u32, Status> {
        let pins = self.held(place, rises | falls)?;
        if !self.edges && rises | falls != 0 {
            return Err(code(NO_EDGES));
        }
        let levels = self.bank.watch(bus, pins, rises, falls);
        if let Some(Some(holder)) = self.holders.get_mut(place) {
            holder.ring = Ring::EMPTY;
        }
        Ok(levels)
    }

    /// Hands out the edges of one look at `now`: the places to wake, one bit each.
    pub fn told(&mut self, edges: Edges, now: u64) -> u32 {
        let mut wake = 0;
        for (place, holder) in self.holders.iter_mut().enumerate() {
            let Some(holder) = holder else { continue };
            let event = Event {
                time_ns: now,
                rises: edges.rises & holder.pins,
                falls: edges.falls & holder.pins,
                levels: edges.levels & holder.pins,
            };
            if event.rises | event.falls != 0 {
                holder.ring.push(event);
                wake |= 1 << place;
            }
        }
        wake
    }

    /// EVENTS: the events of the session, oldest first, and whether some were dropped. They stay
    /// until [`Pins::read_done`].
    pub fn events(
        &self,
        place: usize,
    ) -> Result<(impl ExactSizeIterator<Item = Event> + '_, bool), Status> {
        self.held(place, 0)?;
        let ring = &self.holders[place].as_ref().ok_or(code(FOREIGN))?.ring;
        let events = (0..ring.count).map(|n| ring.events[(ring.first + n) % RING]);
        Ok((events, ring.lost))
    }

    pub fn read_done(&mut self, place: usize) {
        if let Some(Some(holder)) = self.holders.get_mut(place) {
            holder.ring.count = 0;
            holder.ring.lost = false;
        }
    }

    /// The last handle of the session is gone: its pins come to rest.
    pub fn closed(&mut self, bus: &mut impl Bus, place: usize) -> Result<(), Status> {
        let Some(holder) = self.holders.get_mut(place).and_then(Option::take) else {
            return Ok(());
        };
        self.bank.release(bus, holder.pins).map_err(device)
    }
}

/// The pins of the header, GPIO0 to GPIO27.
pub const LAST: usize = PINS - 1;

#[cfg(test)]
mod tests;
