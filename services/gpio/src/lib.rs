// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The pins of the 40-pin header for programs (stafeto#1774): who holds which pin, what a request
//! may name, and the events of each holder. The bank itself is `lib/gpio-bank`; the program
//! (`main.rs`) maps it and speaks `proto/gpio`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use gpio_bank::{ALL, Bank, Bus, Edges, PINS, Pull, Refused, band};
use proto_gpio::{
    BUSY, DEVICE, Event, FOREIGN, FULL, INVALID, NO_EDGES, NOT_ALLOWED, NOT_CONFIGURED, RING,
    Setup, code,
};
use proto_wire::Status;

pub mod file;

/// The sessions of pins at once.
pub const HOLDERS: usize = 8;
/// The labels of the sessions of pins: `HOLDER` and the place above it. A label is given again only
/// after its session is gone.
pub const HOLDER: u64 = 1 << 32;

/// The label of the session of the band on the channel of its thread, and of what that thread tells
/// the main one.
pub const BAND: u64 = 1 << 35;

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
    /// It came through the root of the process service.
    rooted: bool,
    /// Its own handle is gone, and the session of the band keeps its pins.
    left: bool,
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
    /// The session whose pins the thread of the band has.
    band: Option<usize>,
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
            band: None,
        }
    }

    /// The interrupt does not come: WATCH is refused from here on.
    pub fn no_edges(&mut self) {
        self.edges = false;
    }

    pub fn bank(&mut self) -> &mut Bank {
        &mut self.bank
    }

    /// OPEN: the place of a new session that holds `pins`; `rooted` for a process of the process
    /// service.
    pub fn open(&mut self, pins: u32, rooted: bool) -> Result<usize, Status> {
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
            rooted,
            left: false,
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

    /// The levels and the enables of the session at `place` are not the band's now.
    fn own(&self, place: usize) -> Result<(), Status> {
        if self.band == Some(place) {
            return Err(code(BUSY));
        }
        Ok(())
    }

    /// BAND: the pins of the session at `place` for the thread of the band, through `lend`.
    pub fn lend(&mut self, place: usize, lend: &band::Place) -> Result<(), Status> {
        let pins = self.held(place, 0)?;
        if self.holders[place].as_ref().is_some_and(|h| h.rooted) {
            return Err(code(NOT_ALLOWED));
        }
        if self.band.is_some() || !lend.lend(self.bank.lent(pins)) {
            return Err(code(BUSY));
        }
        self.band = Some(place);
        Ok(())
    }

    /// The handle to what was lent was never made.
    pub fn unlend(&mut self, lend: &band::Place) {
        lend.undo();
        self.band = None;
    }

    /// Takes the pins back once the thread of the band is through with them: before each request, and
    /// when that thread says so. They come to rest; a session with no handle of its own ends. Whether
    /// pins came back.
    pub fn take_back(&mut self, bus: &mut impl Bus, lend: &band::Place) -> Result<bool, Status> {
        if !lend.back() {
            return Ok(false);
        }
        let Some(place) = self.band.take() else {
            return Ok(false);
        };
        let Some(holder) = self.holders[place] else {
            return Ok(false);
        };
        self.bank.returned(bus, holder.pins).map_err(device)?;
        if holder.left {
            self.closed(bus, place)?;
        }
        Ok(true)
    }

    pub fn setup(&mut self, bus: &mut impl Bus, place: usize, setup: Setup) -> Result<(), Status> {
        self.held(place, setup.pins)?;
        self.own(place)?;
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
        self.own(place)?;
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

    /// The last handle of the session is gone: its pins come to rest, or stay with the session of the
    /// band until that one goes.
    pub fn closed(&mut self, bus: &mut impl Bus, place: usize) -> Result<(), Status> {
        if self.band == Some(place) && !cfg!(feature = "break-gpio-band-freed-early") {
            if let Some(Some(holder)) = self.holders.get_mut(place) {
                holder.left = true;
                let pins = holder.pins;
                self.bank.watch(bus, pins, 0, 0);
            }
            return Ok(());
        }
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
