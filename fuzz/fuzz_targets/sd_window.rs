// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The window of an SD card (`lib/sd-window`) over a card with any table. The input: a byte of
//! the size of the card, a byte that damages the start header, the entries (19 bytes each: the
//! place, the type, the first and the last sector), and after a byte 0xFF the changes of single
//! bytes of the blocks. The checksums are made after the entries, so that the mutator reaches
//! past them; the changes come after the checksums, so that they are reached too.

#![no_main]

use gpt::{DeviceError, ENTRIES, ENTRY_BYTES, SECTOR, TYPE_DATA, crc32};
use libfuzzer_sys::fuzz_target;
use sd_window::{ALIGN, CardRead, TYPE_STAFETO, find};
use std::collections::BTreeMap;

const ENTRY_SECTORS: u64 = 32;

struct Card {
    blocks: BTreeMap<u64, [u8; SECTOR]>,
    sectors: u64,
}

impl CardRead for Card {
    fn read(&mut self, block: u64, out: &mut [u8; SECTOR]) -> Result<(), DeviceError> {
        assert!(block < self.sectors, "a read past the card");
        *out = self.blocks.get(&block).copied().unwrap_or([0; SECTOR]);
        Ok(())
    }
}

/// The entries of the input: the place, whether it is of the type, the first and the last sector.
type Entry = (u32, bool, u64, u64);

fn card(data: &[u8]) -> Option<(Card, Vec<Entry>, bool, bool)> {
    let (&size, data) = data.split_first()?;
    let (&damaged, mut data) = data.split_first()?;
    let sectors = [68, 1 << 12, 1 << 20, 1 << 33, u64::MAX][usize::from(size) % 5];
    let mut card = Card {
        blocks: BTreeMap::new(),
        sectors,
    };
    let last = sectors - 1;
    let mut entries: Vec<Entry> = Vec::new();
    let mut bytes = vec![0u8; ENTRIES as usize * ENTRY_BYTES];
    while data.len() >= 19 && data[0] != 0xFF {
        let index = u32::from(data[0]) % ENTRIES;
        let ours = data[1] % 2 == 0;
        // A value of 8 bytes, or one counted from the start or the end of the card.
        let place = |how: u8, value: &[u8]| {
            let value = u64::from_le_bytes(value.try_into().expect("eight bytes"));
            match how % 3 {
                0 => value,
                1 => value % 4096,
                _ => last.wrapping_sub(value % 4096),
            }
        };
        let first = place(data[1] >> 1, &data[2..10]);
        let end = place(data[10], &data[11..19]);
        entries.retain(|e| e.0 != index);
        entries.push((index, ours, first, end));
        let e = &mut bytes[index as usize * ENTRY_BYTES..][..ENTRY_BYTES];
        e[..16].copy_from_slice(if ours { &TYPE_STAFETO } else { &TYPE_DATA });
        e[32..40].copy_from_slice(&first.to_le_bytes());
        e[40..48].copy_from_slice(&end.to_le_bytes());
        data = &data[19..];
    }
    for (header, alternate, at) in [(1, last, 2), (last, 1, last - ENTRY_SECTORS)] {
        for (i, sector) in bytes.chunks(SECTOR).enumerate() {
            card.blocks
                .insert(at + i as u64, sector.try_into().expect("a sector"));
        }
        let mut h = [0u8; SECTOR];
        h[..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        for (field, value) in [
            (24, header),
            (32, alternate),
            (40, 2 + ENTRY_SECTORS),
            (48, last - ENTRY_SECTORS - 1),
            (72, at),
        ] {
            h[field..field + 8].copy_from_slice(&u64::to_le_bytes(value));
        }
        h[80..84].copy_from_slice(&ENTRIES.to_le_bytes());
        h[84..88].copy_from_slice(&(ENTRY_BYTES as u32).to_le_bytes());
        h[88..92].copy_from_slice(&crc32(0, &bytes).to_le_bytes());
        let crc = crc32(0, &h[..92]);
        h[16..20].copy_from_slice(&crc.to_le_bytes());
        card.blocks.insert(header, h);
    }
    let damaged = damaged % 2 == 1;
    if damaged {
        card.blocks.get_mut(&1).expect("the start header")[0] ^= 1;
    }
    let mut changed = false;
    for change in data.get(1..).unwrap_or(&[]).chunks_exact(5) {
        let at = u64::from(u16::from_le_bytes([change[0], change[1]]));
        let block = if at < 0x8000 { at } else { last - (at - 0x8000) % 64 };
        let byte = usize::from(u16::from_le_bytes([change[2], change[3]])) % SECTOR;
        if block < sectors {
            card.blocks.entry(block).or_insert([0; SECTOR])[byte] ^= change[4];
            changed |= change[4] != 0;
        }
    }
    Some((card, entries, damaged, changed))
}

fuzz_target!(|data: &[u8]| {
    let Some((mut card, entries, damaged, changed)) = card(data) else {
        return;
    };
    let sectors = card.sectors;
    let Ok(window) = find(&mut card, sectors, &TYPE_STAFETO) else {
        return;
    };
    let (first, size) = (window.first(), window.sectors());
    let end = first + size - 1;
    assert!(size >= 1 && first >= 2 + ENTRY_SECTORS && first % ALIGN == 0);
    assert!(end <= u64::from(u32::MAX) && end < sectors - 1 - ENTRY_SECTORS);
    let mut word = [0; 8];
    let tail = &data[data.len() - data.len().min(8)..];
    word[..tail.len()].copy_from_slice(tail);
    let word = u64::from_le_bytes(word);
    for (sector, count) in [
        (0, 1),
        (size - 1, 1),
        (size - 1, 2),
        (size, 1),
        (u64::MAX, 1),
        (word, 1),
        (word % (2 * size), (word >> 48) as u32),
    ] {
        let read = window.place_read(sector, count);
        let write = window.place_write(sector, count);
        assert_eq!(write.is_some(), read.is_some() && window.writable());
        for (block, count) in read
            .map(|b| (b.block(), b.count()))
            .into_iter()
            .chain(write.map(|b| (b.block(), b.count())))
        {
            assert!(count >= 1 && u64::from(block) >= first);
            assert!(u64::from(block) + u64::from(count) - 1 <= end, "outside the window");
        }
    }
    // With the blocks as the entries made them, the window is judged against the entries.
    if !changed {
        assert_eq!(window.writable(), !damaged, "the backup takes no write");
        let ours: Vec<&Entry> = entries.iter().filter(|e| e.1).collect();
        assert!(matches!(ours[..], [e] if (e.2, e.3) == (first, end)));
        assert!(entries.iter().all(|e| e.1 || e.3 < first || e.2 > end));
    }
});
