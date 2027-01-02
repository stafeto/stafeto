// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The place in the Wi-Fi driver's image that the owner of a board fills with the firmware's
//! files: three regions of fixed offsets behind a mark, all zero in the image as it is built.
//! No file of the firmware is in the tree or in an image built here (stafeto#1925).
//!
//! A file is taken when its sum is one of the known ones: a version nobody has tried is not
//! given to the chip.

/// The mark the slot begins with: `cargo xtask pi5` finds the slot by it.
pub const MARK: [u8; 16] = *b"stafeto-wlanfw1\0";
/// The offsets of the three regions from the mark, and their sizes.
pub const FIRMWARE_AT: usize = 4096;
pub const FIRMWARE_MAX: usize = 640 << 10;
pub const SETTINGS_AT: usize = FIRMWARE_AT + FIRMWARE_MAX;
pub const SETTINGS_MAX: usize = crate::nvram::TEXT_MAX;
/// The table of countries, which a later step gives to the firmware.
pub const COUNTRIES_AT: usize = SETTINGS_AT + SETTINGS_MAX;
pub const COUNTRIES_MAX: usize = 16 << 10;
/// The bytes of the slot.
pub const BYTES: usize = COUNTRIES_AT + COUNTRIES_MAX;

/// The slot as an image is built with it.
pub const fn empty() -> [u8; BYTES] {
    let mut slot = [0; BYTES];
    let mut i = 0;
    while i < MARK.len() {
        slot[i] = MARK[i];
        i += 1;
    }
    slot
}

/// A file that is taken: its length and its SHA-256.
#[derive(Clone, Copy, Debug)]
pub struct Known {
    pub len: usize,
    pub sum: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bad {
    /// Nothing was written to the slot.
    Empty,
    /// The firmware's region holds no file of a known length and sum.
    Firmware,
    /// The same for the settings.
    Settings,
}

/// The files of a filled slot.
#[derive(Debug)]
pub struct Files<'a> {
    pub firmware: &'a [u8],
    /// The settings' text, for [`crate::nvram::convert`].
    pub settings: &'a [u8],
}

fn known<'a>(
    region: &'a [u8],
    list: &[Known],
    sum: impl Fn(&[u8]) -> [u8; 32],
) -> Option<&'a [u8]> {
    list.iter().find_map(|k| {
        let file = region.get(..k.len)?;
        // Nothing but zeros behind the file: a longer file is another one.
        let rest = region[k.len..].iter().all(|&b| b == 0);
        (rest && (cfg!(feature = "break-cyw-slot-unchecked") || sum(file) == k.sum)).then_some(file)
    })
}

/// The firmware and the settings of `slot`, each of a length and a sum of its list. `sum` is
/// SHA-256.
pub fn files<'a>(
    slot: &'a [u8; BYTES],
    firmware: &[Known],
    settings: &[Known],
    sum: impl Fn(&[u8]) -> [u8; 32],
) -> Result<Files<'a>, Bad> {
    let code = &slot[FIRMWARE_AT..SETTINGS_AT];
    if code.iter().take(4096).all(|&b| b == 0) {
        return Err(Bad::Empty);
    }
    Ok(Files {
        firmware: known(code, firmware, &sum).ok_or(Bad::Firmware)?,
        settings: known(&slot[SETTINGS_AT..COUNTRIES_AT], settings, &sum).ok_or(Bad::Settings)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::boxed::Box;
    use std::vec::Vec;

    /// A stand-in for SHA-256: enough to tell the made-up files apart.
    fn sum(data: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, &b) in data.iter().enumerate() {
            out[i % 32] = out[i % 32].wrapping_mul(31).wrapping_add(b);
        }
        out
    }

    fn filled(firmware: &[u8], settings: &[u8]) -> Box<[u8; BYTES]> {
        let mut slot: Box<[u8; BYTES]> = Vec::from(empty()).try_into().unwrap();
        slot[FIRMWARE_AT..][..firmware.len()].copy_from_slice(firmware);
        slot[SETTINGS_AT..][..settings.len()].copy_from_slice(settings);
        slot
    }

    fn of(file: &[u8]) -> [Known; 1] {
        [Known {
            len: file.len(),
            sum: sum(file),
        }]
    }

    #[test]
    fn a_slot_gives_the_files_of_the_known_sums_alone() {
        let (code, text) = (&[7u8; 5000][..], &b"made=up\n"[..]);
        let slot = filled(code, text);
        let got = files(&slot, &of(code), &of(text), sum).unwrap();
        assert_eq!((got.firmware, got.settings), (code, text));
        let mut other = filled(code, text);
        other[FIRMWARE_AT + 100] ^= 1;
        assert_eq!(
            files(&other, &of(code), &of(text), sum).map(drop),
            Err(Bad::Firmware),
            "a changed file was taken"
        );
        let mut longer = filled(code, text);
        longer[FIRMWARE_AT + 5000] = 1;
        assert_eq!(
            files(&longer, &of(code), &of(text), sum).map(drop),
            Err(Bad::Firmware)
        );
        let slot = filled(code, b"made=other\n");
        assert_eq!(
            files(&slot, &of(code), &of(text), sum).map(drop),
            Err(Bad::Settings)
        );
        // Nothing is known: nothing is taken.
        assert_eq!(
            files(&filled(code, text), &[], &of(text), sum).map(drop),
            Err(Bad::Firmware)
        );
    }

    #[test]
    fn a_slot_as_built_is_empty() {
        let slot = filled(&[], &[]);
        assert_eq!(&slot[..16], &MARK);
        assert_eq!(files(&slot, &[], &[], sum).map(drop), Err(Bad::Empty));
    }
}
