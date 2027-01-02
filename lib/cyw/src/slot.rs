// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The place in the Wi-Fi driver's image that the owner of a board fills with the firmware's
//! files: three regions of fixed offsets behind a mark, and two bytes for the country, all zero
//! in the image as it is built. There is no country unless the owner names one.
//! No file of the firmware is in the tree or in an image built here (stafeto#1925).
//!
//! A file is taken when its sum is one of the known ones: a version nobody has tried is not
//! given to the chip.

use crate::up::Country;
use core::fmt;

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
/// The two letters of the owner's country (`cargo xtask pi5 --wlan --country`).
pub const COUNTRY_AT: usize = COUNTRIES_AT + COUNTRIES_MAX;
/// The bytes of the slot.
pub const BYTES: usize = COUNTRY_AT + 2;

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

/// SHA-256 written in hex, as `sha256sum` prints it.
const fn hex(text: &str) -> [u8; 32] {
    let bytes = text.as_bytes();
    assert!(bytes.len() == 64, "a sum of 32 bytes");
    const fn digit(b: u8) -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            _ => panic!("a hex digit"),
        }
    }
    let mut out = [0; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = digit(bytes[2 * i]) << 4 | digit(bytes[2 * i + 1]);
        i += 1;
    }
    out
}

// The files of the package firmware-brcm80211 1:20260519-1~bpo13+1+rpt4, as a Raspberry Pi 5
// with that system has them: lengths and sums alone. A changed file is a new entry.

/// `cyfmac43455-sdio-standard.bin`.
pub const KNOWN_FIRMWARE: &[Known] = &[Known {
    len: 609_309,
    sum: hex("d608f866582519c0a28d86db43040f4f1b98dd1d153e72e9752586546b4a36c3"),
}];
/// `brcmfmac43455-sdio.txt`.
pub const KNOWN_SETTINGS: &[Known] = &[Known {
    len: 2_074,
    sum: hex("ca709be81a78bdb6932936374f39943acbd7af07fae6151011127599a3ce9e3d"),
}];
/// `cyfmac43455-sdio.clm_blob`, which a later step reads.
pub const KNOWN_COUNTRIES: &[Known] = &[Known {
    len: 2_676,
    sum: hex("9823842cae9fb9a5dd1e5fb31f595516ec7deee341354bef30bb3026eee29cc1"),
}];

/// What a refused region holds: the bytes up to its last one that is not zero, and their sum.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Met {
    pub len: usize,
    pub sum: [u8; 32],
}

impl fmt::Display for Met {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} bytes of sha256 ", self.len)?;
        self.sum.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for Met {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bad {
    /// Nothing was written to the slot.
    Empty,
    /// The firmware's region holds no file of a known length and sum.
    Firmware(Met),
    /// The same for the settings.
    Settings(Met),
    /// The same for the table of countries.
    Countries(Met),
    /// The two bytes of the country are no code of one.
    Country,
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

fn met(region: &[u8], sum: impl Fn(&[u8]) -> [u8; 32]) -> Met {
    let len = region.iter().rposition(|&b| b != 0).map_or(0, |at| at + 1);
    Met {
        len,
        sum: sum(&region[..len]),
    }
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
    let text = &slot[SETTINGS_AT..COUNTRIES_AT];
    if code.iter().take(4096).all(|&b| b == 0) {
        return Err(Bad::Empty);
    }
    Ok(Files {
        firmware: known(code, firmware, &sum).ok_or_else(|| Bad::Firmware(met(code, &sum)))?,
        settings: known(text, settings, &sum).ok_or_else(|| Bad::Settings(met(text, &sum)))?,
    })
}

/// The owner's country, `None` when the image names none.
pub fn country(slot: &[u8; BYTES]) -> Result<Option<Country>, Bad> {
    let code = &slot[COUNTRY_AT..COUNTRY_AT + 2];
    if code == [0, 0] {
        let made_up = cfg!(feature = "break-cyw-country-default").then_some(b"XX");
        return Ok(made_up.and_then(|code| Country::new(code)));
    }
    Country::new(code).map(Some).ok_or(Bad::Country)
}

/// The table of countries of `slot`, of a length and a sum of the list.
pub fn countries<'a>(
    slot: &'a [u8; BYTES],
    list: &[Known],
    sum: impl Fn(&[u8]) -> [u8; 32],
) -> Result<&'a [u8], Bad> {
    let table = &slot[COUNTRIES_AT..COUNTRY_AT];
    known(table, list, &sum).ok_or_else(|| Bad::Countries(met(table, &sum)))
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
            Err(Bad::Firmware(Met {
                len: 5000,
                sum: sum(&other[FIRMWARE_AT..][..5000]),
            })),
            "a changed file was taken"
        );
        let mut longer = filled(code, text);
        longer[FIRMWARE_AT + 5000] = 1;
        assert!(matches!(
            files(&longer, &of(code), &of(text), sum).map(drop),
            Err(Bad::Firmware(Met { len: 5001, .. }))
        ));
        let slot = filled(code, b"made=other\n");
        assert!(matches!(
            files(&slot, &of(code), &of(text), sum).map(drop),
            Err(Bad::Settings(Met { len: 11, .. }))
        ));
        // Nothing is known: nothing is taken.
        assert!(matches!(
            files(&filled(code, text), &[], &of(text), sum).map(drop),
            Err(Bad::Firmware(_))
        ));
    }

    #[test]
    fn a_met_sum_reads_as_sha256sum_prints_it() {
        let met = Met {
            len: 3,
            sum: KNOWN_COUNTRIES[0].sum,
        };
        assert_eq!(
            std::format!("{met}"),
            "3 bytes of sha256 9823842cae9fb9a5dd1e5fb31f595516ec7deee341354bef30bb3026eee29cc1"
        );
    }

    #[test]
    fn a_slot_as_built_is_empty() {
        let slot = filled(&[], &[]);
        assert_eq!(&slot[..16], &MARK);
        assert_eq!(files(&slot, &[], &[], sum).map(drop), Err(Bad::Empty));
    }

    #[test]
    fn a_slot_has_the_country_the_owner_named_and_no_other() {
        let mut slot = filled(b"code", b"text");
        assert_eq!(
            country(&slot),
            Ok(None),
            "a country was made up for an image that names none"
        );
        slot[COUNTRY_AT..].copy_from_slice(b"DE");
        assert_eq!(country(&slot), Ok(Country::new(b"DE")));
        for wrong in [b"de", b"D\0", b"D1"] {
            slot[COUNTRY_AT..].copy_from_slice(wrong);
            assert_eq!(country(&slot), Err(Bad::Country));
        }
    }

    #[test]
    fn a_table_of_countries_is_taken_by_its_sum() {
        let table = [9u8; 300];
        let mut slot = filled(b"code", b"text");
        slot[COUNTRIES_AT..][..table.len()].copy_from_slice(&table);
        slot[COUNTRY_AT..].copy_from_slice(b"DE");
        assert_eq!(countries(&slot, &of(&table), sum), Ok(&table[..]));
        slot[COUNTRIES_AT] = 8;
        assert!(matches!(
            countries(&slot, &of(&table), sum),
            Err(Bad::Countries(_))
        ));
    }
}
