// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Tables made here, sound and damaged, on a card in memory that holds only the blocks written.

use super::*;
use gpt::{ENTRIES, ENTRY_BYTES, TYPE_DATA, crc32};
use std::collections::BTreeMap;

/// The sectors of the entries of one copy.
const ENTRY_SECTORS: u64 = 32;
const OTHER: Guid = TYPE_DATA;

#[derive(Clone, Default)]
struct Card {
    blocks: BTreeMap<u64, [u8; SECTOR]>,
    sectors: u64,
    /// The read, counted from 0, that fails, and every one after it.
    fail_at: Option<usize>,
    /// The read, counted from 0, after which the entries of the start copy are other ones.
    change_at: Option<usize>,
    reads: usize,
}

impl CardRead for Card {
    fn read(&mut self, block: u64, out: &mut [u8; SECTOR]) -> Result<(), DeviceError> {
        assert!(block < self.sectors, "a read past the card: {block}");
        if self.fail_at.is_some_and(|at| self.reads >= at) {
            return Err(DeviceError);
        }
        if self.change_at == Some(self.reads) {
            self.blocks.entry(2).or_insert([0; SECTOR])[16] ^= 1;
        }
        self.reads += 1;
        *out = self.blocks.get(&block).copied().unwrap_or([0; SECTOR]);
        Ok(())
    }
}

/// An entry: its place in the table, the type, the first and the last sector.
type Entry = (u32, Guid, u64, u64);

/// A card of `sectors` with a table of `entries` in both copies.
fn card(sectors: u64, entries: &[Entry]) -> Card {
    let mut card = Card {
        sectors,
        ..Card::default()
    };
    let last = sectors - 1;
    let mut bytes = vec![0u8; ENTRIES as usize * ENTRY_BYTES];
    for &(index, kind, first, end) in entries {
        let e = &mut bytes[index as usize * ENTRY_BYTES..][..ENTRY_BYTES];
        e[..16].copy_from_slice(&kind);
        e[16] = index as u8 + 1;
        e[32..40].copy_from_slice(&first.to_le_bytes());
        e[40..48].copy_from_slice(&end.to_le_bytes());
    }
    for (header, alternate, at) in [(1, last, 2), (last, 1, last - ENTRY_SECTORS)] {
        for (i, sector) in bytes.chunks(SECTOR).enumerate() {
            card.blocks
                .insert(at + i as u64, sector.try_into().unwrap());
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
    card
}

const SECTORS: u64 = 1 << 16;
const FIRST: u64 = 4096;
const LAST: u64 = 8191;

/// `entries` after eight others, so that each of them is past the ones `gpt` keeps.
fn ninth(entries: &[Entry]) -> Vec<Entry> {
    (0..8)
        .map(|i| (i + 30, OTHER, 40 + u64::from(i), 40 + u64::from(i)))
        .chain(entries.iter().copied())
        .collect()
}

fn sound() -> Card {
    card(
        SECTORS,
        &[(0, OTHER, 2048, FIRST - 1), (1, TYPE_STAFETO, FIRST, LAST)],
    )
}

fn window_of(card: &Card) -> Result<(u64, u64), Refusal> {
    let mut card = card.clone();
    let sectors = card.sectors;
    find(&mut card, sectors, &TYPE_STAFETO).map(|e| (e.first(), e.sectors()))
}

fn damage(card: &mut Card, block: u64, byte: usize) {
    card.blocks.entry(block).or_insert([0; SECTOR])[byte] ^= 0x10;
}

#[test]
fn the_one_partition_of_the_type_is_the_window() {
    assert_eq!(window_of(&sound()), Ok((FIRST, LAST - FIRST + 1)));
}

fn extent(card: &Card) -> Result<Extent, Refusal> {
    let mut card = card.clone();
    let sectors = card.sectors;
    find(&mut card, sectors, &TYPE_STAFETO)
}

#[test]
fn a_damaged_start_copy_gives_a_window_for_reads_only() {
    let start = [(1, 24), (2, 0), (2 + ENTRY_SECTORS - 1, 511)];
    let end = [
        (SECTORS - 1, 24),
        (SECTORS - 1 - ENTRY_SECTORS, 0),
        (SECTORS - 2, 511),
    ];
    assert!(extent(&sound()).unwrap().writable());
    for (block, byte) in start {
        let mut card = sound();
        damage(&mut card, block, byte);
        let window = extent(&card).unwrap();
        assert_eq!(
            (window.first(), window.sectors(), window.writable()),
            (FIRST, LAST - FIRST + 1, false),
            "{block}"
        );
        assert!(window.place_write(0, 1).is_none(), "a write by the backup");
        assert_eq!(window.place_read(0, 1).unwrap().block(), FIRST as u32);
        for (other, at) in end {
            let mut card = card.clone();
            damage(&mut card, other, at);
            assert_eq!(window_of(&card), Err(Refusal::NoTable), "{block} {other}");
        }
    }
}

#[test]
fn a_damaged_end_copy_leaves_the_window_of_the_start_copy() {
    for (block, byte) in [(SECTORS - 1, 24), (SECTORS - 2, 511)] {
        let mut card = sound();
        damage(&mut card, block, byte);
        let window = extent(&card).unwrap();
        assert!(window.writable() && !window.backup_differs(), "{block}");
    }
}

#[test]
fn a_valid_backup_with_other_entries_is_told_and_the_start_copy_wins() {
    let mut card_ = sound();
    let other = card(SECTORS, &[(0, TYPE_STAFETO, 16384, 20479)]);
    for block in SECTORS - 1 - ENTRY_SECTORS..SECTORS {
        if let Some(bytes) = other.blocks.get(&block) {
            card_.blocks.insert(block, *bytes);
        }
    }
    let window = extent(&card_).unwrap();
    assert_eq!((window.first(), window.writable()), (FIRST, true));
    assert!(window.backup_differs());
    assert!(!extent(&sound()).unwrap().backup_differs());
}

/// The sound card written onto a card twice its size that had another table: the old backup lies
/// at the end.
fn on_a_larger_card() -> Card {
    let mut grown = sound();
    grown.sectors = SECTORS * 2;
    let old = card(SECTORS * 2, &[(0, TYPE_STAFETO, 16384, 20479)]);
    for block in SECTORS * 2 - 1 - ENTRY_SECTORS..SECTORS * 2 {
        if let Some(bytes) = old.blocks.get(&block) {
            grown.blocks.insert(block, *bytes);
        }
    }
    grown
}

#[test]
fn the_old_backup_of_a_larger_card_is_passed_over() {
    let window = extent(&on_a_larger_card()).unwrap();
    assert_eq!(
        (window.first(), window.writable(), window.backup_differs()),
        (FIRST, true, false)
    );
}

#[test]
fn the_old_backup_of_a_larger_card_never_takes_a_write() {
    let mut card = on_a_larger_card();
    damage(&mut card, 1, 24);
    let window = extent(&card).unwrap();
    assert_eq!(
        window.first(),
        16384,
        "the stale table is the one that reads"
    );
    assert!(window.place_write(0, 1).is_none(), "a write by the backup");
}

#[test]
fn a_range_that_leaves_the_partition_has_no_blocks() {
    let window = extent(&sound()).unwrap();
    let size = window.sectors();
    let placed = |sector, count| {
        let read = window
            .place_read(sector, count)
            .map(|b| (b.block(), b.count()));
        let write = window
            .place_write(sector, count)
            .map(|b| (b.block(), b.count()));
        assert_eq!(read, write, "place {sector} {count}");
        read
    };
    assert_eq!(placed(0, 1), Some((FIRST as u32, 1)));
    assert_eq!(placed(size - 8, 8), Some((LAST as u32 - 7, 8)));
    assert_eq!(placed(0, size as u32), Some((FIRST as u32, size as u16)));
    for (sector, count) in [
        (size, 1),
        (size - 1, 2),
        (0, size as u32 + 1),
        (u64::MAX, 1),
        (u64::MAX - FIRST, 1),
        ((1 << 32) - FIRST, 1),
        (0, 0),
        (0, 1 << 16),
        (0, u32::MAX),
    ] {
        assert_eq!(
            placed(sector, count),
            None,
            "a range outside: {sector} {count}"
        );
    }
}

#[test]
fn a_partition_that_shares_a_sector_with_another_is_refused() {
    for (first, last) in [
        (2048, FIRST),
        (LAST, LAST + 100),
        (FIRST + 8, FIRST + 9),
        (2048, LAST + 100),
        (FIRST, LAST),
    ] {
        // Before and after the partition in the table, and past the entries `gpt` keeps.
        let ours = (60, TYPE_STAFETO, FIRST, LAST);
        for index in [0, ENTRIES - 1] {
            let other = (index, OTHER, first, last);
            for entries in [vec![other, ours], ninth(&[ours, other])] {
                let card = card(SECTORS, &entries);
                assert_eq!(window_of(&card), Err(Refusal::Overlap), "{first} {last}");
            }
        }
    }
}

#[test]
fn two_partitions_of_the_type_are_refused() {
    for index in [2, 8, ENTRIES - 1] {
        let two = [
            (1, TYPE_STAFETO, FIRST, LAST),
            (index, TYPE_STAFETO, 16384, 20479),
        ];
        for entries in [two.to_vec(), ninth(&two)] {
            let card = card(SECTORS, &entries);
            assert_eq!(window_of(&card), Err(Refusal::Twice), "{index}");
        }
    }
}

#[test]
fn a_table_without_the_type_gives_no_window() {
    assert_eq!(window_of(&card(SECTORS, &[])), Err(Refusal::NoPartition));
    let card = card(SECTORS, &[(0, OTHER, FIRST, LAST)]);
    assert_eq!(window_of(&card), Err(Refusal::NoPartition));
}

#[test]
fn an_entry_outside_the_usable_sectors_refuses_the_table() {
    let usable = SECTORS - ENTRY_SECTORS - 2;
    let fine = card(SECTORS, &[(20, TYPE_STAFETO, FIRST, usable)]);
    assert_eq!(window_of(&fine), Ok((FIRST, usable - FIRST + 1)));
    // The partition of the system and another one, within the entries `gpt` keeps and past them.
    let nine = |kind, first, last| {
        let mut entries: Vec<Entry> = (0..8)
            .map(|i| (i, OTHER, 40 + u64::from(i), 40 + u64::from(i)))
            .collect();
        entries.push((8, kind, first, last));
        if kind == OTHER {
            entries.push((9, TYPE_STAFETO, FIRST, LAST));
        }
        card(SECTORS, &entries)
    };
    for (first, last) in [
        (FIRST * 4, usable + 1),
        (FIRST * 4, SECTORS),
        (FIRST * 4, u64::MAX),
        (0, 0),
        (32, 39),
        (20000, 19999),
    ] {
        for kind in [TYPE_STAFETO, OTHER] {
            let card = nine(kind, first, last);
            assert_eq!(window_of(&card), Err(Refusal::NoTable), "{first} {last}");
        }
        let alone = card(SECTORS, &[(0, TYPE_STAFETO, first, last)]);
        assert_eq!(window_of(&alone), Err(Refusal::NoTable), "{first} {last}");
    }
    // Such an entry in the start copy alone: the end copy, for reads.
    let mut mixed = sound();
    let bad = nine(OTHER, 32, 39);
    for block in 1..2 + ENTRY_SECTORS {
        mixed.blocks.insert(block, bad.blocks[&block]);
    }
    assert!(!extent(&mixed).unwrap().writable());
}

#[test]
fn a_card_smaller_than_its_table_says_gives_no_window() {
    let mut card = sound();
    card.sectors = LAST + 1;
    card.blocks.retain(|&block, _| block <= LAST);
    assert_eq!(window_of(&card), Err(Refusal::NoTable));
    for sectors in [0, 1, 67] {
        card.sectors = sectors;
        assert_eq!(window_of(&card), Err(Refusal::NoTable), "{sectors}");
    }
}

#[test]
fn a_partition_between_two_blocks_of_the_volume_is_refused() {
    for first in FIRST + 1..FIRST + ALIGN {
        let card = card(SECTORS, &[(0, TYPE_STAFETO, first, LAST)]);
        assert_eq!(window_of(&card), Err(Refusal::Unaligned), "{first}");
    }
}

#[test]
fn a_partition_past_the_reach_of_a_command_is_refused() {
    const REACH: u64 = 1 << 32;
    let big = REACH * 4;
    let last = card(big, &[(0, TYPE_STAFETO, REACH - 8, REACH - 1)]);
    let mut at_the_end = last.clone();
    let window_at_the_end = find(&mut at_the_end, big, &TYPE_STAFETO).unwrap();
    let block = window_at_the_end.place_write(7, 1).unwrap();
    assert_eq!(block.block(), u32::MAX);
    for (first, last) in [
        (REACH - 8, REACH),
        (REACH, REACH + 7),
        (REACH * 2, REACH * 3),
    ] {
        let card = card(big, &[(0, TYPE_STAFETO, first, last)]);
        assert_eq!(window_of(&card), Err(Refusal::Reach), "{first} {last}");
    }
    // The largest card a number names: the sums of the table stay whole.
    let card = card(u64::MAX, &[(0, TYPE_STAFETO, FIRST, LAST)]);
    assert_eq!(window_of(&card), Ok((FIRST, LAST - FIRST + 1)));
}

#[test]
fn a_read_that_fails_gives_no_window() {
    let mut counted = sound();
    find(&mut counted, SECTORS, &TYPE_STAFETO).unwrap();
    // The header and the entries of the check, of the search and of the overlap, then the backup.
    let primary = 1 + 3 * ENTRY_SECTORS as usize;
    assert_eq!(counted.reads, primary + 1 + ENTRY_SECTORS as usize);
    for at in 0..primary {
        let mut card = sound();
        card.fail_at = Some(at);
        assert_eq!(window_of(&card), Err(Refusal::Read), "{at}");
    }
    // The backup is read for a line alone: the window stands without it.
    for at in primary..counted.reads {
        let mut card = sound();
        card.fail_at = Some(at);
        assert!(extent(&card).unwrap().writable(), "{at}");
    }
}

#[test]
fn entries_that_change_between_two_reads_give_no_window() {
    for walk in [1, 2] {
        let mut card = sound();
        card.change_at = Some(1 + walk * ENTRY_SECTORS as usize);
        assert_eq!(window_of(&card), Err(Refusal::NoTable), "{walk}");
    }
}

fn mix(seed: &mut u64) -> u64 {
    *seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *seed;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_E9CB);
    z ^ (z >> 31)
}

#[test]
fn random_tables_give_a_window_exactly_when_one_partition_of_the_type_stands_apart() {
    let mut seed = 1616;
    let (mut given, mut refused) = (0, 0);
    for round in 0..2000 {
        let mut entries: Vec<Entry> = Vec::new();
        for _ in 0..1 + mix(&mut seed) % 6 {
            let index = (mix(&mut seed) % u64::from(ENTRIES)) as u32;
            if entries.iter().any(|e| e.0 == index) {
                continue;
            }
            let kind = if mix(&mut seed).is_multiple_of(3) {
                TYPE_STAFETO
            } else {
                OTHER
            };
            let first = 40 + mix(&mut seed) % 64 * 8 + u64::from(mix(&mut seed).is_multiple_of(8));
            let last = first + mix(&mut seed) % 128;
            entries.push((index, kind, first, last));
        }
        let ours: Vec<&Entry> = entries.iter().filter(|e| e.1 == TYPE_STAFETO).collect();
        let expected = match ours[..] {
            [&(index, _, first, last)] => {
                let shared = entries
                    .iter()
                    .any(|e| e.0 != index && e.2 <= last && e.3 >= first);
                (!shared && first % ALIGN == 0).then_some((first, last - first + 1))
            }
            _ => None,
        };
        let got = window_of(&card(SECTORS, &entries)).ok();
        assert_eq!(got, expected, "round {round}: {entries:?}");
        match got {
            Some(_) => given += 1,
            None => refused += 1,
        }
    }
    assert!(given > 100 && refused > 100, "{given} {refused}");
}

#[test]
fn the_window_of_the_whole_card_reads_and_never_writes() {
    let card = Extent::whole_for_reading(1000);
    assert!(!card.writable());
    assert_eq!(card.place_read(0, 32).map(|b| b.block()), Some(0));
    assert_eq!(card.place_read(968, 32).map(|b| b.block()), Some(968));
    assert!(card.place_read(969, 32).is_none());
    assert!(card.place_write(0, 1).is_none());
}
