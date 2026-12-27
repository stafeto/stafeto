// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use super::*;

/// A firmware with a variable and a clock that moves with the pauses.
struct Fake {
    time: Option<u64>,
    stored: Vec<u8>,
    writes: u32,
    refuses: bool,
    /// The clock does not move at all.
    stands: bool,
    stood: u32,
    paused: Vec<(u32, u64)>,
}

impl Fake {
    fn new() -> Fake {
        Fake {
            time: Some(1_800_000_000),
            stored: Vec::new(),
            writes: 0,
            refuses: false,
            stands: false,
            stood: 0,
            paused: Vec::new(),
        }
    }

    fn holding(count: u32, time: u64) -> Fake {
        let mut fake = Fake::new();
        fake.stored = Record { count, time }.encode().to_vec();
        fake
    }

    /// The next start, `after` seconds after the last one was handed over.
    fn start(&mut self, after: u64) -> Start {
        if !self.stands {
            self.time = self.time.map(|t| t + after);
        }
        run(self, false)
    }

    fn record(&self) -> Record {
        Record::decode(&self.stored).unwrap()
    }
}

impl Firmware for Fake {
    fn now(&mut self) -> Option<u64> {
        self.time
    }
    fn read(&mut self, into: &mut [u8; RECORD_SIZE]) -> Option<usize> {
        if self.stored.is_empty() {
            return None;
        }
        let len = self.stored.len().min(RECORD_SIZE);
        into[..len].copy_from_slice(&self.stored[..len]);
        Some(self.stored.len())
    }
    fn write(&mut self, record: &[u8; RECORD_SIZE]) -> bool {
        if self.refuses {
            return false;
        }
        self.writes += 1;
        self.stored = record.to_vec();
        true
    }
    fn pause(&mut self, count: u32, seconds: u64) {
        self.paused.push((count, seconds));
        if !self.stands {
            self.time = self.time.map(|t| t + seconds);
        }
    }
    fn clock_stands(&mut self) {
        self.stood += 1;
    }
}

#[test]
fn a_system_that_never_lasts_climbs_the_ladder() {
    let mut fake = Fake::new();
    let starts: Vec<(u32, Mode)> = (0..11)
        .map(|_| {
            let start = fake.start(20);
            (start.count, start.mode)
        })
        .collect();
    use Mode::{Console, Normal, Safe};
    assert_eq!(
        starts,
        [
            (1, Normal),
            (2, Normal),
            (3, Normal),
            (4, Normal),
            (5, Normal),
            (6, Safe),
            (7, Safe),
            (8, Safe),
            (9, Console),
            (10, Console),
            (11, Console),
        ]
    );
    assert_eq!(
        fake.paused,
        [
            (4, PAUSE_FOURTH_S),
            (5, PAUSE_FIFTH_S),
            (9, PAUSE_LAST_S),
            (10, PAUSE_LAST_S),
            (11, PAUSE_LAST_S),
        ]
    );
    assert_eq!(fake.writes, 11);
}

#[test]
fn the_time_is_the_one_after_the_pause() {
    let mut fake = Fake::holding(4, 1_800_000_000);
    let start = fake.start(20);
    assert_eq!(start.count, 5);
    assert_eq!(fake.record().time, 1_800_000_000 + 20 + PAUSE_FIFTH_S);
}

#[test]
fn a_system_that_lasted_is_at_its_first_start_again() {
    let mut fake = Fake::holding(9, 1_800_000_000);
    assert_eq!(fake.start(WINDOW_S).count, 10);
    assert_eq!(fake.start(WINDOW_S + 1).count, 1);
    assert!(fake.paused.len() == 1);
}

#[test]
fn a_clock_that_went_back_or_is_silent_counts_from_one() {
    let now = 1_800_000_000;
    assert_eq!(
        count(
            Some(Record {
                count: 7,
                time: now
            }),
            Some(now - 1)
        ),
        1
    );
    assert_eq!(
        count(
            Some(Record {
                count: 7,
                time: now
            }),
            None
        ),
        1
    );
    assert_eq!(count(None, Some(now)), 1);
    let mut fake = Fake::holding(8, now);
    fake.time = None;
    assert_eq!(
        run(&mut fake, false),
        Start {
            count: 1,
            mode: Mode::Normal
        }
    );
    assert_eq!(fake.writes, 0);
}

#[test]
fn a_variable_of_another_shape_counts_from_one() {
    let good = Record {
        count: 7,
        time: 1_800_000_000,
    }
    .encode();
    let mut other_version = good;
    other_version[0] = 2;
    assert_eq!(Record::decode(&good[..15]), None);
    assert_eq!(Record::decode(&other_version), None);
    for stored in [
        good[..8].to_vec(),
        [good.to_vec(), vec![0; 8]].concat(),
        other_version.to_vec(),
    ] {
        let mut fake = Fake::new();
        fake.stored = stored;
        assert_eq!(fake.start(1).count, 1);
        assert_eq!(fake.record().count, 1);
    }
}

#[test]
fn a_store_that_refuses_the_write_gives_a_normal_start() {
    let mut fake = Fake::holding(12, 1_800_000_000);
    fake.refuses = true;
    let start = fake.start(20);
    assert_eq!((start.count, start.mode), (13, Mode::Normal));
}

#[test]
fn the_count_stops_at_its_largest_value() {
    let mut fake = Fake::holding(u32::MAX, 1_800_000_000);
    assert_eq!(fake.start(1).count, u32::MAX);
}

#[test]
fn the_vpn_image_pauses_and_keeps_its_mode() {
    for count in 1..20 {
        let (pause, mode) = step(count, true);
        assert_eq!(mode, Mode::Normal);
        assert_eq!(pause >= PAUSE_LAST_S, count >= 6);
    }
}

#[test]
fn every_pause_ends_before_the_timer_of_the_firmware() {
    // UEFI arms 5 minutes for a boot application; the rest of the loader takes seconds.
    for count in [1, 4, 5, 6, 9, u32::MAX] {
        for vpn in [false, true] {
            assert!(step(count, vpn).0 <= 180, "start {count}");
        }
    }
}

#[test]
fn the_mode_is_written_into_the_boot_image() {
    let none = mode_file(Start {
        count: 0,
        mode: Mode::Normal,
    });
    let mut image =
        bootimg::write::image(&[("init", b"init".as_slice()), (MODE_FILE, &none)]).unwrap();
    let start = Start {
        count: 9,
        mode: Mode::Console,
    };
    assert!(stamp(&mut image, start));
    let parsed = bootimg::BootImage::parse(&image).unwrap();
    let file = parsed.files().find(|f| f.name == MODE_FILE).unwrap();
    assert_eq!(from_mode_file(file.data), Some(start));
    let mut without = bootimg::write::image(&[("init", b"init".as_slice())]).unwrap();
    assert!(!stamp(&mut without, start));
    let mut other = bootimg::write::image(&[(MODE_FILE, [0u8; 16].as_slice())]).unwrap();
    assert!(!stamp(&mut other, start));
}

#[test]
fn a_clock_that_does_not_move_never_reaches_the_safe_mode() {
    let mut fake = Fake::new();
    fake.stands = true;
    for _ in 0..20 {
        let start = fake.start(3600);
        assert!(start.count <= 3 && start.mode == Mode::Normal, "{start:?}");
    }
    assert_eq!(fake.stood, 6);
}

#[test]
fn a_clock_that_starts_from_the_same_date_counts_from_one_after_its_first_pause() {
    // Each power-on begins at the same date and runs a few seconds before the loader reads it.
    let mut fake = Fake::new();
    let date = fake.time.unwrap();
    let starts: Vec<u32> = (0..10)
        .map(|_| {
            fake.time = Some(date + 5);
            run(&mut fake, false).count
        })
        .collect();
    assert_eq!(starts, [1, 2, 3, 4, 1, 2, 3, 4, 1, 2]);
    assert_eq!(fake.stood, 0);
}
