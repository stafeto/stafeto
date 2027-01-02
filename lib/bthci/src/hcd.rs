// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A firmware file in the .hcd format: commands one after another, each an opcode of two
//! bytes, a length and the parameters. A file for the chip of the Pi 5 writes its memory
//! and ends with one command that starts what was written. The whole file is checked before
//! the first record goes to the chip. Zeros may follow the last record: a place in a boot
//! image is longer than the file in it.
//!
//! [`accept`] copies the bytes into memory of the caller's own and checks, sums and gives out
//! that copy, so that a source that changes under it changes nothing. Where the bytes come
//! from, and which sums the caller knows, is the caller's business.

use sha2::{Digest, Sha256};

/// The vendor command that writes into the memory of the chip: an address, then data.
pub const WRITE: u16 = 0xfc4c;
/// The vendor command that starts the firmware, the last one of a file.
pub const LAUNCH: u16 = 0xfc4e;
/// The largest place for a file.
pub const MAX: usize = 128 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bad {
    TooLarge,
    /// Nothing but zeros: no file was put there.
    Empty,
    /// The bytes end inside a record, or before the command that starts the firmware.
    Truncated,
    /// A command other than the two, at this offset.
    Opcode(usize),
    /// A record with no room for its address, at this offset.
    Short(usize),
    /// A byte other than zero after the last record, at this offset.
    Tail(usize),
    /// A sound file with a sum the caller does not know.
    Sum([u8; 32]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record<'a> {
    pub opcode: u16,
    pub params: &'a [u8],
}

/// The sums of the files a caller takes.
#[derive(Clone, Copy, Debug)]
pub enum Sums<'a> {
    Known(&'a [[u8; 32]]),
    /// Any sound file, for an explicit line of configuration.
    Any,
}

/// A file that passed every check, made by [`accept`] alone.
#[derive(Clone, Copy, Debug)]
pub struct Firmware<'a> {
    /// The records alone, without the zeros after them.
    file: &'a [u8],
}

/// The record at the start of `bytes` and what follows it.
fn record(bytes: &[u8]) -> Option<(Record<'_>, &[u8])> {
    let (&[low, high, len], rest) = bytes.split_first_chunk()?;
    let (params, rest) = rest.split_at_checked(usize::from(len))?;
    let opcode = u16::from_le_bytes([low, high]);
    Some((Record { opcode, params }, rest))
}

/// Copies `source` into `copy` and takes the copy when it is a sound file with a sum of
/// `sums`.
pub fn accept<'a>(source: &[u8], copy: &'a mut [u8], sums: Sums) -> Result<Firmware<'a>, Bad> {
    if source.len() > MAX {
        return Err(Bad::TooLarge);
    }
    let copy = copy.get_mut(..source.len()).ok_or(Bad::TooLarge)?;
    copy.copy_from_slice(source);
    let firmware = Firmware::parse(copy)?;
    let sum = firmware.sha256();
    match sums {
        Sums::Known(known) if !known.contains(&sum) && !cfg!(feature = "break-bt-sum") => {
            Err(Bad::Sum(sum))
        }
        _ => Ok(firmware),
    }
}

impl<'a> Firmware<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Firmware<'a>, Bad> {
        if bytes.iter().all(|&b| b == 0) {
            return Err(Bad::Empty);
        }
        let mut rest = bytes;
        loop {
            let at = bytes.len() - rest.len();
            let (record, after) = record(rest).ok_or(Bad::Truncated)?;
            match record.opcode {
                WRITE if record.params.len() >= 4 => {}
                LAUNCH if record.params.len() == 4 => {
                    let end = bytes.len() - after.len();
                    let tail = after.iter().position(|&b| b != 0);
                    if let Some(n) = tail
                        && !cfg!(feature = "break-bt-hcd-tail")
                    {
                        return Err(Bad::Tail(end + n));
                    }
                    return Ok(Firmware {
                        file: &bytes[..end],
                    });
                }
                WRITE | LAUNCH => return Err(Bad::Short(at)),
                _ => return Err(Bad::Opcode(at)),
            }
            rest = after;
        }
    }

    /// The length of the file without the zeros.
    pub fn len(&self) -> usize {
        self.file.len()
    }

    pub fn is_empty(&self) -> bool {
        self.file.is_empty()
    }

    /// The records in the order they go to the chip, the start of the firmware last.
    pub fn records(&self) -> impl Iterator<Item = Record<'a>> + use<'a> {
        let mut rest = self.file;
        core::iter::from_fn(move || {
            let (record, after) = record(rest)?;
            rest = after;
            Some(record)
        })
    }

    /// The SHA-256 of the file.
    pub fn sha256(&self) -> [u8; 32] {
        Sha256::digest(self.file).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file made by hand: two writes of made-up bytes and the start.
    const FILE: [u8; 22] = [
        0x4c, 0xfc, 6, 0x00, 0x10, 0x20, 0x00, 0xaa, 0xbb, // write
        0x4c, 0xfc, 4, 0x02, 0x10, 0x20, 0x00, // write of no data
        0x4e, 0xfc, 4, 0xff, 0xff, 0xff,
    ];

    fn file() -> Vec<u8> {
        let mut file = FILE.to_vec();
        file.push(0xff);
        file
    }

    fn check(bytes: &[u8]) -> Option<Bad> {
        accept(bytes, &mut vec![0; bytes.len()], Sums::Any).err()
    }

    #[test]
    fn a_file_gives_its_records_and_its_sum() {
        let mut place = file();
        let mut copy = vec![0; 4096];
        let alone = accept(&place, &mut copy, Sums::Any).unwrap().sha256();
        place.resize(4096, 0);
        let firmware = accept(&place, &mut copy, Sums::Known(&[alone])).unwrap();
        assert_eq!(firmware.len(), 23);
        assert_eq!(firmware.sha256(), alone);
        let records: Vec<_> = firmware.records().collect();
        assert_eq!(
            records.iter().map(|r| r.opcode).collect::<Vec<_>>(),
            [WRITE, WRITE, LAUNCH]
        );
        assert_eq!(records[0].params, [0, 0x10, 0x20, 0, 0xaa, 0xbb]);
        assert_eq!(records[2].params, [0xff; 4]);
    }

    #[test]
    fn a_file_with_a_changed_byte_has_a_sum_nobody_knows() {
        let mut copy = [0; 64];
        let known = [accept(&file(), &mut copy, Sums::Any).unwrap().sha256()];
        let mut changed = file();
        changed[7] ^= 1;
        let refused = accept(&changed, &mut copy, Sums::Known(&known));
        assert!(
            matches!(refused, Err(Bad::Sum(sum)) if sum != known[0]),
            "an unknown sum was taken"
        );
        assert!(matches!(
            accept(&file(), &mut copy, Sums::Known(&[])),
            Err(Bad::Sum(_))
        ));
        assert!(accept(&changed, &mut copy, Sums::Any).is_ok());
        assert_eq!(
            accept(&file(), &mut copy[..10], Sums::Any).err(),
            Some(Bad::TooLarge)
        );
    }

    #[test]
    fn nothing_but_zeros_follows_the_start() {
        for at in [23, 40, 99] {
            let mut place = file();
            place.resize(100, 0);
            place[at] = 1;
            assert_eq!(
                check(&place),
                Some(Bad::Tail(at)),
                "a tail after the start was taken"
            );
        }
        let mut twice = file();
        twice.extend(file());
        assert_eq!(check(&twice), Some(Bad::Tail(23)));
    }

    #[test]
    fn a_damaged_file_is_refused() {
        assert_eq!(check(&[]), Some(Bad::Empty));
        assert_eq!(check(&[0; 64]), Some(Bad::Empty));
        assert_eq!(check(&vec![0; MAX + 1]), Some(Bad::TooLarge));
        let file = file();
        for cut in 1..file.len() {
            assert_eq!(check(&file[..cut]), Some(Bad::Truncated), "{cut}");
        }
        let with = |at: usize, value: u8| {
            let mut f = file.clone();
            f[at] = value;
            check(&f)
        };
        // A command that resets the chip, one that sets the speed.
        assert_eq!(with(0, 0x03), Some(Bad::Opcode(0)));
        assert_eq!(with(9, 0x18), Some(Bad::Opcode(9)));
        assert_eq!(with(11, 3), Some(Bad::Short(9)));
        assert_eq!(with(18, 3), Some(Bad::Short(16)));
    }

    /// Every byte of the file in turn takes every value, and the check answers each.
    #[test]
    fn every_damaged_byte_has_an_answer() {
        let file = file();
        let mut copy = [0; 64];
        for at in 0..file.len() {
            for value in 0..=255 {
                let mut damaged = file.clone();
                damaged[at] = value;
                if let Ok(firmware) = accept(&damaged, &mut copy, Sums::Any) {
                    assert_eq!(firmware.records().last().unwrap().opcode, LAUNCH);
                }
            }
        }
    }
}
