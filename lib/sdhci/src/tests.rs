// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The driver against the model of `model.rs`.

use crate::card::{self, Scr, Switch};
use crate::device::{CELL, Config, Event, Failure, Kind, Outcome, Reject, Sd};
use crate::model::{CAPS_BOARD, Model, Setup};
use crate::regs::{CAP_64BIT_V3, ERR_ADMA};
use gpt::{DeviceError, SECTOR, TYPE_DATA};
use sd_window::{Extent, TYPE_STAFETO};

type Driver<'a> = Sd<&'a Model>;

const SEC: u64 = 1_000_000_000;
/// The partition of this system on the card of the tests.
const FIRST: u32 = 0x20_0000;
const LAST: u32 = 0x2F_FFFF;

fn config() -> Config {
    Config {
        irq: true,
        power_when_off: false,
    }
}

fn driver(m: &Model) -> Driver<'_> {
    Sd::new(m, config(), m.table(), m.cells())
}

/// Polls until an event other than work, waiting in the model's time.
fn next(sd: &mut Driver<'_>, m: &Model) -> Event {
    for _ in 0..200_000 {
        match sd.poll() {
            Event::Working => {}
            Event::Idle => {
                let wake = sd.wake();
                if wake.at == u64::MAX {
                    return Event::Idle;
                }
                m.pass(wake);
            }
            event => return event,
        }
    }
    panic!("the driver never stops waiting");
}

fn up(m: &Model) -> Driver<'_> {
    let mut sd = driver(m);
    assert_eq!(next(&mut sd, m), Event::Up, "{:?}", m.log_lines());
    sd
}

fn down(setup: Setup, set: impl FnOnce(&Model)) -> (Failure, u64) {
    let m = Model::new(setup);
    set(&m);
    let started = m.now();
    let mut sd = driver(&m);
    match next(&mut sd, &m) {
        Event::Failed(f) => (f, m.now() - started),
        other => panic!("the start was not refused: {other:?}"),
    }
}

fn outcome(sd: &mut Driver<'_>, m: &Model) -> Outcome {
    match next(sd, m) {
        Event::Done(c) => c.outcome,
        other => panic!("no answer: {other:?} {:?}", m.log_lines()),
    }
}

/// The window of this system on the card, from a table written there by `gpt`.
fn extent(sd: &mut Driver<'_>, m: &Model) -> Extent {
    struct Writer<'a>(&'a Model, u64);
    impl gpt::Device for Writer<'_> {
        fn sectors(&self) -> u64 {
            self.1
        }
        fn read(&mut self, sector: u64, out: &mut [u8]) -> Result<(), DeviceError> {
            for (i, block) in out.chunks_exact_mut(SECTOR).enumerate() {
                block.copy_from_slice(&self.0.block(sector as u32 + i as u32));
            }
            Ok(())
        }
        fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), DeviceError> {
            for (i, block) in data.chunks_exact(SECTOR).enumerate() {
                self.0.put_block(
                    sector as u32 + i as u32,
                    block.try_into().expect("a sector"),
                );
            }
            Ok(())
        }
        fn flush(&mut self) -> Result<(), DeviceError> {
            Ok(())
        }
    }
    let sectors = sd.info().expect("up").sectors;
    let parts = [
        gpt::New {
            kind: TYPE_DATA,
            first: 2048,
            last: u64::from(FIRST) - 1,
            name: "boot",
        },
        gpt::New {
            kind: TYPE_STAFETO,
            first: u64::from(FIRST),
            last: u64::from(LAST),
            name: "stafeto",
        },
    ];
    gpt::create(&mut Writer(m, sectors), &parts, 9).expect("a table");
    let extent = sd_window::find(sd, sectors, &TYPE_STAFETO).expect("the partition");
    m.window(FIRST, LAST);
    extent
}

fn pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i / 7) as u8).wrapping_add(i as u8))
        .collect()
}

fn write(
    sd: &mut Driver<'_>,
    m: &Model,
    e: &Extent,
    cell: u8,
    sector: u64,
    data: &[u8],
) -> Outcome {
    m.fill(cell, data);
    let blocks = e
        .place_write(sector, (data.len() / SECTOR) as u32)
        .expect("inside");
    sd.write(cell, blocks).expect("taken");
    outcome(sd, m)
}

fn read(
    sd: &mut Driver<'_>,
    m: &Model,
    e: &Extent,
    cell: u8,
    sector: u64,
    count: u32,
) -> (Outcome, Vec<u8>) {
    let blocks = e.place_read(sector, count).expect("inside");
    sd.read(cell, blocks).expect("taken");
    let out = outcome(sd, m);
    (out, m.cell(cell, count as usize * SECTOR))
}

fn flush(sd: &mut Driver<'_>, m: &Model) -> Outcome {
    sd.flush().expect("taken");
    outcome(sd, m)
}

/// The bytes of the card from a sector of the partition.
fn on_card(m: &Model, sector: u64, len: usize) -> Vec<u8> {
    (0..len / SECTOR)
        .flat_map(|i| m.block(FIRST + sector as u32 + i as u32))
        .collect()
}

fn count(m: &Model, index: u8) -> usize {
    m.commands().iter().filter(|c| **c == index).count()
}

#[test]
fn the_start_takes_the_card_to_fifty_megahertz() {
    let m = Model::new(Setup::default());
    let sd = up(&m);
    let info = sd.info().expect("info");
    assert_eq!(info.sectors, 1 << 22);
    assert_eq!(
        (info.clock_hz, info.high_speed, info.signal_18),
        (50_000_000, true, false)
    );
    assert_eq!(m.card_clock(), 50_000_000);
    assert!(!info.address_64);
    assert_eq!(
        m.commands(),
        [
            0, 8, 55, 41, 55, 41, 55, 41, 2, 3, 9, 7, 55, 51, 55, 6, 6, 6, 13, 48, 48, 17
        ],
        "the order of the start"
    );
    assert_eq!(m.full_resets(), 0, "the controller was reset whole");
}
