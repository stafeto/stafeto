// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The boot reports (HID 1.11, appendix B) and the keys they hold down.
//!
//! [`Held`] keeps two sets for one interface: the keys the device reports and
//! the keys the reader was told of. [`Held::take`] hands out one difference,
//! so a reader with little room takes what fits and the rest waits. Whatever
//! the reports are, every press handed out is followed by its release once the
//! device reports the key up or [`Held::release_all`] is called.

use crate::keys;

/// The bytes of a keyboard's and of a mouse's boot report; further bytes are
/// the device's own and stay unread.
pub const KEYBOARD_LEN: usize = 8;
pub const MOUSE_LEN: usize = 3;
/// The usages that report an error and name no key: ErrorRollOver, POSTFail
/// and ErrorUndefined (HID Usage Tables 1.5, chapter 10; HID 1.11, appendix C).
const ERRORS: core::ops::RangeInclusive<u8> = 1..=3;
/// The numbers of the three buttons of a mouse (`BTN_LEFT` and the two after
/// it).
pub const BUTTON_LEFT: u16 = 0x110;

/// A report shorter than its format: it changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Short;

/// The movement a mouse report carries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Motion {
    pub x: i8,
    pub y: i8,
}

/// A key or a button that went down or up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Change {
    pub code: u16,
    pub pressed: bool,
}

/// Room for the key numbers up to 319, the buttons among them.
const WORDS: usize = 5;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Set([u64; WORDS]);

const MODIFIERS: Set = {
    let mut set = [0; WORDS];
    let mut i = 0;
    while i < keys::MODIFIERS.len() {
        let code = keys::MODIFIERS[i] as usize;
        set[code / 64] |= 1 << (code % 64);
        i += 1;
    }
    Set(set)
};

impl Set {
    fn add(&mut self, code: u16) {
        if let Some(word) = self.0.get_mut(usize::from(code / 64)) {
            *word |= 1 << (code % 64);
        }
    }

    /// The lowest code of `self` without `other`, among the modifiers or among
    /// the rest.
    fn first_beyond(&self, other: &Set, modifiers: bool) -> Option<u16> {
        (0..WORDS).find_map(|i| {
            let kind = if modifiers {
                MODIFIERS.0[i]
            } else {
                !MODIFIERS.0[i]
            };
            let bits = self.0[i] & !other.0[i] & kind;
            (bits != 0).then(|| (i * 64) as u16 + bits.trailing_zeros() as u16)
        })
    }
}

/// The keys one interface holds down. Two keyboards may hold the same key:
/// merging the interfaces is the work of the service.
#[derive(Clone, Copy, Debug, Default)]
pub struct Held {
    reported: Set,
    told: Set,
    /// Down since before the reader came: it hears nothing of them.
    muted: Set,
    lost: bool,
}

impl Held {
    fn report(&mut self, next: Set) {
        for i in 0..WORDS {
            let quiet = !self.muted.0[i];
            let (old, new, told) = (
                self.reported.0[i] & quiet,
                next.0[i] & quiet,
                self.told.0[i],
            );
            self.muted.0[i] &= next.0[i];
            // A key that went down and up again, or up and down again, before
            // the reader took either change.
            let unseen = (old & !new & !told) | (!old & new & told);
            if unseen != 0 && !cfg!(feature = "break-lost-unmarked") {
                self.lost = true;
            }
        }
        self.reported = next;
    }

    /// Takes a boot report of a keyboard.
    pub fn keyboard(&mut self, report: &[u8]) -> Result<(), Short> {
        let mut bytes = [0; KEYBOARD_LEN];
        if cfg!(feature = "break-short-report") {
            let n = report.len().min(KEYBOARD_LEN);
            bytes[..n].copy_from_slice(&report[..n]);
        } else {
            bytes.copy_from_slice(report.get(..KEYBOARD_LEN).ok_or(Short)?);
        }
        let [modifiers, _, pressed @ ..] = bytes;
        // Such a report says nothing about which keys are down: it is dropped
        // whole.
        if pressed.iter().any(|u| ERRORS.contains(u)) && !cfg!(feature = "break-rollover-releases")
        {
            return Ok(());
        }
        let mut next = Set::default();
        for (bit, code) in keys::MODIFIERS.into_iter().enumerate() {
            if modifiers & 1 << bit != 0 {
                next.add(code.into());
            }
        }
        for usage in pressed {
            let code = keys::key(usage);
            if code != 0 {
                next.add(code.into());
            }
        }
        self.report(next);
        Ok(())
    }

    /// Takes a boot report of a mouse: the buttons become held keys, the
    /// movement is handed back.
    pub fn mouse(&mut self, report: &[u8]) -> Result<Motion, Short> {
        let mut bytes = [0; MOUSE_LEN];
        if cfg!(feature = "break-short-report") {
            let n = report.len().min(MOUSE_LEN);
            bytes[..n].copy_from_slice(&report[..n]);
        } else {
            bytes.copy_from_slice(report.get(..MOUSE_LEN).ok_or(Short)?);
        }
        let [buttons, x, y] = bytes;
        let mut next = Set::default();
        for bit in 0..3 {
            if buttons & 1 << bit != 0 {
                next.add(BUTTON_LEFT + bit);
            }
        }
        self.report(next);
        Ok(Motion {
            x: x as i8,
            y: y as i8,
        })
    }

    /// The keys any of `parts` holds, taken as the report of one device: two
    /// keyboards that hold one key press it once, and it is released when the
    /// last of them lets go.
    pub fn merge<'a>(&mut self, parts: impl IntoIterator<Item = &'a Held>) {
        let mut next = Set::default();
        for part in parts {
            for (word, more) in next.0.iter_mut().zip(part.reported.0) {
                *word |= more;
            }
        }
        self.report(next);
    }

    /// The device is gone or reset: nothing is down.
    pub fn release_all(&mut self) {
        self.report(Set::default());
    }

    /// Another reader takes over: it has been told of nothing, and the keys
    /// down now are kept from it, press and release, until the device reports
    /// them up.
    pub fn new_reader(&mut self) {
        self.told = Set::default();
        self.lost = false;
        if !cfg!(feature = "break-new-reader") {
            self.muted = self.reported;
        }
    }

    /// The next change the reader has yet to be told, marked as told: releases
    /// come first, modifiers last among them and first among the presses.
    pub fn take(&mut self) -> Option<Change> {
        let told = self.told;
        let mut reported = self.reported;
        for i in 0..WORDS {
            reported.0[i] &= !self.muted.0[i];
        }
        let release = told
            .first_beyond(&reported, false)
            .or_else(|| told.first_beyond(&reported, true));
        let change = match release {
            Some(code) => Change {
                code,
                pressed: false,
            },
            None => Change {
                code: reported
                    .first_beyond(&told, true)
                    .or_else(|| reported.first_beyond(&told, false))?,
                pressed: true,
            },
        };
        let (word, bit) = (usize::from(change.code / 64), 1 << (change.code % 64));
        self.told.0[word] ^= bit;
        Some(change)
    }

    /// Whether the last reports of both hold the same keys down.
    pub fn same_keys(&self, other: &Held) -> bool {
        self.reported == other.reported
    }

    /// Whether a press or a release went unseen since the last call.
    pub fn take_lost(&mut self) -> bool {
        core::mem::take(&mut self.lost)
    }
}
