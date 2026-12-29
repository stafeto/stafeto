// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the USB input service decides apart from the controllers and the calls
//! it makes: the arguments init gives it ([`Plan`]), what the devices hold down
//! and how it reaches the holder of the focus ([`Inputs`]), and which lines
//! about a port go to the console ([`Limit`]). Tested on the host.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use input_focus::focus::{Focus, Reader, Source};
use proto_input::{EV_REL, Event, REL_X, REL_Y};
use usb::descriptor::Boot;
use usb::hid::Held;
use xhci::DEVICES;

/// The most controllers one service serves.
pub const CONTROLLERS: usize = 2;
/// The most interfaces of one device the service serves.
pub const INTERFACES: usize = 2;

/// The start arguments: the physical address of the DMA object, which init puts
/// first, then the record's: the count of controllers, the value `CAPLENGTH`
/// must have (init's stop of a controller writes at that offset) and the offset
/// of each controller's registers in the window, each a `u32`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    pub dma: u64,
    pub count: usize,
    pub caplength: u32,
    pub registers: [u32; CONTROLLERS],
}

impl Plan {
    pub fn read(own: &[u8]) -> Option<Plan> {
        let (dma, rest) = own.split_first_chunk::<8>()?;
        let mut words = rest
            .as_chunks::<4>()
            .0
            .iter()
            .map(|w| u32::from_le_bytes(*w));
        let count = words.next()? as usize;
        let caplength = words.next()?;
        let mut registers = [0; CONTROLLERS];
        if count == 0 || count > CONTROLLERS {
            return None;
        }
        for r in registers.iter_mut().take(count) {
            *r = words.next()?;
        }
        let dma = u64::from_le_bytes(*dma);
        (dma != 0).then_some(Plan {
            dma,
            count,
            caplength,
            registers,
        })
    }
}

/// What one interface of a device holds down.
#[derive(Clone, Copy)]
struct Part {
    boot: Boot,
    held: Held,
}

/// The keys of all devices as one keyboard and one set of buttons.
struct Merged(Held);

impl Source for Merged {
    fn take(&mut self) -> Option<Event> {
        self.0.take().map(|c| Event::key(c.code, c.pressed))
    }

    fn new_reader(&mut self) {
        self.0.new_reader();
    }

    fn take_lost(&mut self) -> bool {
        self.0.take_lost()
    }
}

type Parts = [[Option<Part>; INTERFACES]; DEVICES];

/// The devices of all controllers and their way to the holder of the focus.
/// Each method says whether the holder has something to read.
pub struct Inputs {
    parts: [Parts; CONTROLLERS],
    merged: Merged,
    reader: Reader,
    /// Reports too short for their protocol, for the console.
    short: u32,
}

impl Inputs {
    pub fn new(focus: &Focus) -> Inputs {
        Inputs {
            parts: [[[None; INTERFACES]; DEVICES]; CONTROLLERS],
            merged: Merged(Held::default()),
            reader: focus.reader(),
            short: 0,
        }
    }

    pub const fn short(&self) -> u32 {
        self.short
    }

    fn part(&mut self, controller: usize, device: u8, interface: u8) -> Option<&mut Option<Part>> {
        self.parts
            .get_mut(controller)?
            .get_mut(usize::from(device))?
            .get_mut(usize::from(interface))
    }

    pub fn attached(&mut self, controller: usize, device: u8, interface: u8, boot: Boot) {
        if let Some(part) = self.part(controller, device, interface) {
            *part = Some(Part {
                boot,
                held: Held::default(),
            });
        }
    }

    /// A report of an interface. The movement of a mouse goes before its
    /// buttons, so that a button is pressed at the new place.
    pub fn report(
        &mut self,
        focus: &mut Focus,
        controller: usize,
        device: u8,
        interface: u8,
        bytes: &[u8],
    ) -> bool {
        let mut pushed = false;
        let mut short = false;
        let mut moved_alone = false;
        if let Some(Some(part)) = self.part(controller, device, interface) {
            let before = part.held;
            match part.boot {
                Boot::Keyboard => short = part.held.keyboard(bytes).is_err(),
                Boot::Mouse => match part.held.mouse(bytes) {
                    Ok(motion) => {
                        for (code, value) in [(REL_X, motion.x), (REL_Y, motion.y)] {
                            if value != 0 {
                                pushed |= focus.event(Event {
                                    kind: EV_REL,
                                    code,
                                    value: i32::from(value),
                                });
                            }
                        }
                    }
                    Err(_) => short = true,
                },
            }
            moved_alone = part.held.same_keys(&before);
        }
        if short {
            self.short = self.short.saturating_add(1);
            return false;
        }
        // Most reports of a mouse change no key: the merge over every device is left out.
        if !moved_alone {
            self.merge();
        }
        pushed | self.feed(focus)
    }

    /// The device left or is reset: what it held down goes up.
    pub fn detached(&mut self, focus: &mut Focus, controller: usize, device: u8) -> bool {
        let Some(parts) = self
            .parts
            .get_mut(controller)
            .and_then(|c| c.get_mut(usize::from(device)))
        else {
            return false;
        };
        if !cfg!(feature = "break-usb-gone-kept") {
            *parts = [None; INTERFACES];
        }
        self.merge();
        self.feed(focus)
    }

    fn merge(&mut self) {
        self.merged.0.merge(
            self.parts
                .iter()
                .flatten()
                .flatten()
                .flatten()
                .map(|p| &p.held),
        );
    }

    /// What the ring had no room for, and a new holder: after GRANT and after
    /// each READ.
    pub fn feed(&mut self, focus: &mut Focus) -> bool {
        focus.feed(&mut self.merged, &mut self.reader).pushed
    }
}

/// The lines about ports that a device can bring about again and again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    OverCurrent,
    Muted,
}

/// How long one port says one thing once.
pub const QUIET_MS: u64 = 60_000;
/// The ports and things remembered at once.
const ENTRIES: usize = 32;

#[derive(Clone, Copy)]
struct Entry {
    key: (u8, u8, Kind),
    until: u64,
    held_back: u32,
}

/// One line a minute for each controller, port and kind; the rest are counted.
pub struct Limit {
    entries: [Option<Entry>; ENTRIES],
}

impl Default for Limit {
    fn default() -> Limit {
        Limit::new()
    }
}

impl Limit {
    pub const fn new() -> Limit {
        Limit {
            entries: [None; ENTRIES],
        }
    }

    /// Whether the line is said now, and how many like it were held back since
    /// the last one. With every entry taken and none over, the line is held.
    pub fn pass(&mut self, controller: u8, port: u8, kind: Kind, now_ms: u64) -> Option<u32> {
        if cfg!(feature = "break-usb-note-unlimited") {
            return Some(0);
        }
        let key = (controller, port, kind);
        let at = self
            .entries
            .iter()
            .position(|e| e.is_some_and(|e| e.key == key))
            .or_else(|| {
                self.entries
                    .iter()
                    .position(|e| e.is_none_or(|e| now_ms >= e.until))
            })?;
        let entry = &mut self.entries[at];
        let mut held_back = 0;
        if let Some(e) = entry
            && e.key == key
        {
            if now_ms < e.until {
                e.held_back = e.held_back.saturating_add(1);
                return None;
            }
            held_back = e.held_back;
        }
        *entry = Some(Entry {
            key,
            until: now_ms.saturating_add(QUIET_MS),
            held_back: 0,
        });
        Some(held_back)
    }
}

#[cfg(test)]
mod tests;
