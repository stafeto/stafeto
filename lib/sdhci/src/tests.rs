// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The driver against the model of `model`.

use crate::card::{self, Scr, Switch};
use crate::card::{CELL, Config, Event, Failure, Kind, Outcome, Reject, Sd};
use crate::model::{CAPS_BOARD, Faults, Model, Setup};
use crate::regs::CAP_64BIT_V3;
use gpt::{DeviceError, SECTOR, TYPE_DATA};
use sd_window::{CardRead, Extent, TYPE_STAFETO};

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
    for _ in 0..1_000_000 {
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
    assert_eq!(
        next(&mut sd, m),
        Event::Up,
        "the start did not finish: {:?}",
        m.log_lines()
    );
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
            for (i, block) in out.as_chunks_mut::<SECTOR>().0.iter_mut().enumerate() {
                *block = self.0.block(sector as u32 + i as u32);
            }
            Ok(())
        }
        fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), DeviceError> {
            for (i, block) in data.as_chunks::<SECTOR>().0.iter().enumerate() {
                self.0.put_block(sector as u32 + i as u32, *block);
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

#[test]
fn the_first_command_after_the_fast_clock_waits_for_the_card() {
    let m = Model::new(Setup::default());
    let mut sd = driver(&m);
    let event = next(&mut sd, &m);
    assert_eq!(
        m.lost_commands(),
        0,
        "a command before the card's clock was ready"
    );
    assert_eq!(event, Event::Up, "{:?}", m.log_lines());
}

#[test]
fn the_first_command_after_a_lower_clock_waits_for_the_card() {
    let m = Model::new(Setup::default());
    // The start is left alone, so that the change of the clock before a request is what is seen.
    m.faults(|f| f.quick_clock = true);
    let (mut sd, e) = ready(&m);
    m.faults(|f| {
        f.quick_clock = false;
        f.data_crc_fast = true;
    });
    for _ in 0..3 {
        assert_eq!(read(&mut sd, &m, &e, 0, 0, 1).0, Outcome::Io);
    }
    assert_eq!(read(&mut sd, &m, &e, 0, 0, 1).0, Outcome::Ok);
    assert_eq!(m.card_clock(), 25_000_000);
    assert_eq!(
        m.lost_commands(),
        0,
        "a command before the card's clock was ready"
    );
}

/// A started driver with the window of the partition.
fn ready(m: &Model) -> (Driver<'_>, Extent) {
    let mut sd = up(m);
    let e = extent(&mut sd, m);
    (sd, e)
}

/// The failure that follows the answer of the request that met it.
fn failed(sd: &mut Driver<'_>, m: &Model) -> Failure {
    match next(sd, m) {
        Event::Failed(f) => f,
        other => panic!("the driver did not go down: {other:?} {:?}", m.log_lines()),
    }
}

#[test]
fn a_slot_without_an_answer_is_a_slot_without_a_card() {
    let (failure, ns) = down(Setup::default(), |m| {
        m.faults(|f| f.no_answer = vec![(8, u32::MAX), (55, u32::MAX)]);
    });
    assert_eq!(failure, Failure::NoCard);
    assert!(ns < 2 * SEC, "{ns} ns to find no card");
    assert_eq!(down(Setup::default(), Model::pull_card).0, Failure::NoPower);
    let off = Setup {
        power: false,
        ..Setup::default()
    };
    let m = Model::new(off);
    m.pull_card();
    let mut sd = Sd::new(
        &m,
        Config {
            power_when_off: true,
            ..config()
        },
        m.table(),
        m.cells(),
    );
    assert_eq!(next(&mut sd, &m), Event::Failed(Failure::NoCard));
}

#[test]
fn a_card_or_a_controller_this_driver_cannot_use_is_refused_with_a_line() {
    let base = Setup::default();
    let refused = [
        (
            Setup {
                if_condition: false,
                ..base
            },
            Failure::NotHighCapacity,
        ),
        (
            Setup {
                high_capacity: false,
                ..base
            },
            Failure::NotHighCapacity,
        ),
        (
            Setup {
                locked: true,
                ..base
            },
            Failure::Locked,
        ),
        (
            Setup {
                wide: false,
                ..base
            },
            Failure::Unusable,
        ),
        (
            Setup {
                caps: CAPS_BOARD & !(1 << 19),
                ..base
            },
            Failure::NoAdma,
        ),
        (
            Setup {
                caps: CAPS_BOARD & !0xFF00,
                ..base
            },
            Failure::NoBaseClock,
        ),
        (
            Setup {
                caps: CAPS_BOARD & !CAP_64BIT_V3,
                cells_pa: 1 << 32,
                ..base
            },
            Failure::AddressReach,
        ),
    ];
    for (setup, expected) in refused {
        let m = Model::new(setup);
        let mut sd = driver(&m);
        assert_eq!(next(&mut sd, &m), Event::Failed(expected), "{setup:?}");
        assert_eq!(
            m.log_lines().last().expect("a line"),
            &format!("sd: down: {expected:?}")
        );
        assert_eq!(sd.flush(), Err(Reject::Down));
        assert_eq!(next(&mut sd, &m), Event::Idle);
    }
}

#[test]
fn a_card_with_its_cache_on_is_refused() {
    let setup = Setup {
        cache_on: true,
        ..Setup::default()
    };
    assert_eq!(down(setup, |_| {}).0, Failure::CacheOn);
    // A card without the extension registers has no cache to ask about.
    let old = Setup {
        extension: false,
        ..setup
    };
    let m = Model::new(old);
    up(&m);
    assert_eq!(count(&m, 48), 0);
}

#[test]
fn a_bus_without_power_stays_off_unless_the_owner_allows_it() {
    let off = Setup {
        power: false,
        ..Setup::default()
    };
    assert_eq!(down(off, |_| {}).0, Failure::NoPower);
    let m = Model::new(off);
    let mut sd = Sd::new(
        &m,
        Config {
            power_when_off: true,
            ..config()
        },
        m.table(),
        m.cells(),
    );
    assert_eq!(next(&mut sd, &m), Event::Up, "{:?}", m.log_lines());
}

#[test]
fn lines_left_at_1_8_volts_stay_there() {
    let setup = Setup {
        signal_18: true,
        ..Setup::default()
    };
    let m = Model::new(setup);
    let (mut sd, e) = ready(&m);
    let info = sd.info().expect("info");
    assert_eq!((info.signal_18, info.clock_hz), (true, 50_000_000));
    let data = pattern(1, 4096);
    assert_eq!(write(&mut sd, &m, &e, 0, 8, &data), Outcome::Ok);
    assert_eq!(on_card(&m, 8, data.len()), data);
}

#[test]
fn a_card_without_high_speed_runs_at_25_megahertz() {
    for setup in [
        Setup {
            high_speed: false,
            ..Setup::default()
        },
        Setup {
            switch: false,
            ..Setup::default()
        },
    ] {
        let m = Model::new(setup);
        let sd = up(&m);
        let info = sd.info().expect("info");
        assert_eq!((info.clock_hz, info.high_speed), (25_000_000, false));
    }
}

#[test]
fn a_controller_of_version_2_divides_by_a_power_of_two() {
    let setup = Setup {
        version: 1,
        caps: (CAPS_BOARD & !CAP_64BIT_V3 & !0xFF00) | (52 << 8),
        ..Setup::default()
    };
    let m = Model::new(setup);
    let (mut sd, e) = ready(&m);
    // 52 MHz over 2 is the fastest clock under 50 MHz.
    assert_eq!(sd.info().expect("info").clock_hz, 26_000_000);
    assert_eq!(m.card_clock(), 26_000_000);
    let data = pattern(2, 1024);
    assert_eq!(write(&mut sd, &m, &e, 1, 0, &data), Outcome::Ok);
    assert_eq!(on_card(&m, 0, data.len()), data);
}

#[test]
fn memory_past_4_gib_takes_64_bit_descriptors() {
    let setup = Setup {
        table_pa: 0x2_0000_0000,
        cells_pa: 0x2_0001_0000,
        ..Setup::default()
    };
    let m = Model::new(setup);
    let (mut sd, e) = ready(&m);
    assert!(sd.info().expect("info").address_64);
    let data = pattern(3, CELL);
    assert_eq!(write(&mut sd, &m, &e, 3, 64, &data), Outcome::Ok);
    assert_eq!(read(&mut sd, &m, &e, 2, 64, 32), (Outcome::Ok, data));
}

#[test]
fn a_request_of_several_blocks_asks_the_controller_to_stop_it() {
    let m = Model::new(Setup::default());
    let (mut sd, e) = ready(&m);
    let started = m.auto_stopped().len();
    for blocks in [1usize, 4] {
        let data = pattern(3, blocks * SECTOR);
        assert_eq!(write(&mut sd, &m, &e, 0, 16, &data), Outcome::Ok);
        let (out, back) = read(&mut sd, &m, &e, 1, 16, blocks as u32);
        assert_eq!((out, back), (Outcome::Ok, data));
    }
    assert_eq!(m.auto_stopped()[started..], [25, 18]);
}

#[test]
fn blocks_written_come_back_and_stay_inside_the_window() {
    let m = Model::new(Setup::default());
    let (mut sd, e) = ready(&m);
    for (cell, sector, blocks) in [(0u8, 0u64, 1usize), (1, 100, 32), (2, 7, 3)] {
        let data = pattern(cell + 11, blocks * SECTOR);
        assert_eq!(write(&mut sd, &m, &e, cell, sector, &data), Outcome::Ok);
        assert!(
            on_card(&m, sector, data.len()) == data,
            "the card does not hold what was written"
        );
        assert!(
            !m.programming(),
            "a write was answered while the card still programs"
        );
    }
    let last = u64::from(LAST - FIRST);
    let data = pattern(40, SECTOR);
    assert_eq!(write(&mut sd, &m, &e, 3, last, &data), Outcome::Ok);
    assert_eq!(m.block(LAST).to_vec(), data);
    assert_eq!(
        m.writes(),
        [(FIRST, 1), (FIRST + 100, 32), (FIRST + 7, 3), (LAST, 1)]
    );
    assert_eq!(flush(&mut sd, &m), Outcome::Ok);
}

#[test]
fn what_the_card_returns_is_what_the_cell_holds() {
    let m = Model::new(Setup::default());
    let (mut sd, e) = ready(&m);
    let data = pattern(5, CELL);
    for (i, block) in data.chunks(SECTOR).enumerate() {
        m.put_block(FIRST + 200 + i as u32, block.try_into().expect("a sector"));
    }
    // The program leaves dirty lines in the cell before the read.
    m.fill(1, &pattern(99, CELL));
    assert!(
        read(&mut sd, &m, &e, 1, 200, 32) == (Outcome::Ok, data),
        "the cell does not hold what the card sent"
    );
}

#[test]
fn a_flush_asks_the_card_for_its_state() {
    let m = Model::new(Setup::default());
    let (mut sd, e) = ready(&m);
    assert_eq!(
        write(&mut sd, &m, &e, 0, 0, &pattern(1, SECTOR)),
        Outcome::Ok
    );
    let asked = count(&m, 13);
    assert_eq!(flush(&mut sd, &m), Outcome::Ok);
    assert_eq!(count(&m, 13), asked + 1, "flush did not ask the card");
}

#[test]
fn a_write_whose_programming_failed_is_written_again() {
    let m = Model::new(Setup::default());
    let (mut sd, e) = ready(&m);
    // A single block tells it in the status that follows, many blocks in the answer to Auto
    // CMD12.
    for (sector, blocks) in [(16, 1), (32, 2)] {
        m.faults(|f| f.program_fails = 1);
        let data = pattern(8, blocks * SECTOR);
        let writes = m.writes().len();
        assert_eq!(write(&mut sd, &m, &e, 0, sector, &data), Outcome::Ok);
        assert!(
            on_card(&m, sector, data.len()) == data,
            "an answered write is not on the card"
        );
        assert_eq!(m.writes().len(), writes + 2);
    }
}

#[test]
fn an_error_of_the_line_is_retried_without_a_reset_of_the_controller() {
    for (name, set) in [
        (
            "a response",
            (|f: &mut Faults| f.response_crc = vec![(17, 1)]) as fn(&mut Faults),
        ),
        ("no answer", |f| f.no_answer = vec![(17, 1)]),
        ("a data block", |f| f.data_crc = 1),
        ("the table", |f| f.adma = 1),
    ] {
        let m = Model::new(Setup::default());
        let (mut sd, e) = ready(&m);
        let data = pattern(21, SECTOR);
        m.put_block(FIRST + 5, data.clone().try_into().expect("a sector"));
        m.faults(set);
        let got = read(&mut sd, &m, &e, 0, 5, 1);
        assert_eq!(m.full_resets(), 0, "the controller was reset whole");
        assert_eq!(got, (Outcome::Ok, data), "after {name}");
        assert_eq!(sd.errors(), 1);
    }
}

#[test]
fn an_error_in_a_write_of_many_blocks_stops_it_and_writes_it_again() {
    let m = Model::new(Setup::default());
    let (mut sd, e) = ready(&m);
    let data = pattern(33, 8 * SECTOR);
    m.faults(|f| f.write_stops_at = Some((3, 1)));
    let stops = count(&m, 12);
    assert_eq!(write(&mut sd, &m, &e, 0, 40, &data), Outcome::Ok);
    assert_eq!(on_card(&m, 40, data.len()), data);
    assert_eq!(count(&m, 12), stops + 1, "the transfer was not stopped");
    assert_eq!(m.writes().len(), 2);
}

#[test]
fn a_request_is_tried_three_times() {
    let m = Model::new(Setup::default());
    let (mut sd, e) = ready(&m);
    let before = count(&m, 17);
    m.faults(|f| f.response_crc = vec![(17, 10)]);
    assert_eq!(
        read(&mut sd, &m, &e, 0, 0, 1).0,
        Outcome::Io,
        "a request was tried more than three times"
    );
    assert_eq!(count(&m, 17) - before, 3, "tries of one request");
    m.faults(|f| f.response_crc.clear());
    assert_eq!(read(&mut sd, &m, &e, 0, 0, 1).0, Outcome::Ok);
}

#[test]
fn a_card_that_stays_busy_costs_eight_seconds_at_most() {
    let m = Model::new(Setup::default());
    let (mut sd, e) = ready(&m);
    m.faults(|f| f.stuck_busy = true);
    let started = m.now();
    assert_eq!(
        write(&mut sd, &m, &e, 0, 0, &pattern(1, SECTOR)),
        Outcome::Io
    );
    let ns = m.now() - started;
    assert!(ns < 10 * SEC, "{ns} ns");
}

#[test]
fn no_step_of_a_wait_holds_the_owner() {
    let m = Model::new(Setup::default());
    let (mut sd, e) = ready(&m);
    m.faults(|f| f.stuck_busy = true);
    m.fill(0, &pattern(1, SECTOR));
    sd.write(0, e.place_write(0, 1).expect("inside"))
        .expect("taken");
    loop {
        let before = m.now();
        let event = sd.poll();
        assert!(
            m.now() - before < 10_000,
            "a step of {} ns",
            m.now() - before
        );
        match event {
            Event::Done(_) => break,
            Event::Idle => m.pass(sd.wake()),
            _ => {}
        }
    }
}

#[test]
fn a_driver_without_an_interrupt_polls_its_way() {
    let m = Model::new(Setup::default());
    let mut sd = Sd::new(&m, Config::default(), m.table(), m.cells());
    assert_eq!(next(&mut sd, &m), Event::Up);
    assert!(!sd.wake().irq);
    assert_eq!(flush(&mut sd, &m), Outcome::Ok);
}

#[test]
fn a_reset_that_does_not_end_puts_the_driver_down() {
    let m = Model::new(Setup::default());
    let (mut sd, e) = ready(&m);
    m.faults(|f| {
        f.response_crc = vec![(17, 1)];
        f.reset_stuck = true;
    });
    assert_eq!(read(&mut sd, &m, &e, 0, 0, 1).0, Outcome::Io);
    assert_eq!(failed(&mut sd, &m), Failure::ResetStuck);
}

#[test]
fn a_start_that_cannot_finish_ends_in_time() {
    type Fault = fn(&mut Faults);
    for (set, expected) in [
        (
            (|f: &mut Faults| f.reset_stuck = true) as Fault,
            Failure::ResetStuck,
        ),
        (|f| f.clock_stuck = true, Failure::ClockStuck),
        (|f| f.never_ready = true, Failure::Start),
        (|f| f.no_answer = vec![(2, u32::MAX)], Failure::Start),
        (|f| f.data_crc = u32::MAX, Failure::Start),
    ] {
        let (failure, ns) = down(Setup::default(), |m| m.faults(set));
        assert_eq!(failure, expected);
        assert!(ns < 3 * SEC, "{ns} ns");
    }
}

#[test]
fn a_card_pulled_out_takes_no_more_requests() {
    // Between two requests.
    let m = Model::new(Setup::default());
    let (mut sd, e) = ready(&m);
    m.pull_card();
    m.insert_card();
    sd.read(0, e.place_read(0, 1).expect("inside"))
        .expect("taken");
    assert_eq!(outcome(&mut sd, &m), Outcome::Io);
    assert_eq!(
        failed(&mut sd, &m),
        Failure::CardGone,
        "a removal was forgotten"
    );
    // With no request at all: the next step says so.
    let m = Model::new(Setup::default());
    let mut sd = up(&m);
    m.pull_card();
    assert_eq!(sd.poll(), Event::Failed(Failure::CardGone));
    // In the middle of one.
    let m = Model::new(Setup::default());
    let (mut sd, e) = ready(&m);
    sd.write(0, e.place_write(0, 32).expect("inside"))
        .expect("taken");
    while m.writes().is_empty() {
        sd.poll();
    }
    m.pull_card();
    let started = m.now();
    assert_eq!(outcome(&mut sd, &m), Outcome::Io);
    assert!(m.now() - started < SEC);
    assert_eq!(failed(&mut sd, &m), Failure::CardGone);
    assert_eq!(sd.flush(), Err(Reject::Down));
}

#[test]
fn a_card_that_lost_its_power_is_started_again_and_the_next_flush_fails_once() {
    let m = Model::new(Setup::default());
    let (mut sd, e) = ready(&m);
    let data = pattern(61, SECTOR);
    assert_eq!(write(&mut sd, &m, &e, 0, 9, &data), Outcome::Ok);
    m.lose_power();
    assert_eq!(read(&mut sd, &m, &e, 1, 9, 1), (Outcome::Ok, data));
    assert_eq!(count(&m, 2), 2, "the card was not started again");
    assert_eq!(flush(&mut sd, &m), Outcome::Io, "a flush after a new start");
    assert_eq!(flush(&mut sd, &m), Outcome::Ok);
    // A flush that finds the card gone is the one that fails.
    m.lose_power();
    assert_eq!(flush(&mut sd, &m), Outcome::Io);
    assert_eq!(flush(&mut sd, &m), Outcome::Ok);
}

#[test]
fn another_card_in_the_slot_takes_no_request() {
    let m = Model::new(Setup::default());
    let (mut sd, e) = ready(&m);
    m.swap_card(0x9999, 1 << 22);
    let got = read(&mut sd, &m, &e, 0, 0, 1).0;
    assert_eq!(got, Outcome::Io, "another card answered a request");
    assert_eq!(failed(&mut sd, &m), Failure::CardChanged);
    assert!(m.writes().is_empty());
}

#[test]
fn a_third_start_within_a_minute_puts_the_driver_down() {
    let m = Model::new(Setup::default());
    let (mut sd, e) = ready(&m);
    for _ in 0..2 {
        m.lose_power();
        assert_eq!(read(&mut sd, &m, &e, 0, 0, 1).0, Outcome::Ok);
    }
    m.lose_power();
    assert_eq!(
        read(&mut sd, &m, &e, 0, 0, 1).0,
        Outcome::Io,
        "a third start was made"
    );
    assert_eq!(failed(&mut sd, &m), Failure::TooManyStarts);
}

#[test]
fn data_errors_in_three_requests_lower_the_clock() {
    let m = Model::new(Setup::default());
    let (mut sd, e) = ready(&m);
    m.faults(|f| f.data_crc_fast = true);
    for _ in 0..3 {
        assert_eq!(read(&mut sd, &m, &e, 0, 0, 1).0, Outcome::Io);
    }
    assert_eq!(
        read(&mut sd, &m, &e, 0, 0, 1).0,
        Outcome::Ok,
        "the clock was not lowered"
    );
    assert_eq!(m.card_clock(), 25_000_000);
    // The console takes the first four errors.
    let lines = m.log_lines();
    assert_eq!(lines.iter().filter(|l| l.contains("failed at")).count(), 4);
    assert!(sd.errors() >= 9);
}

#[test]
fn one_request_at_a_time_within_a_cell() {
    let m = Model::new(Setup::default());
    let mut sd = driver(&m);
    assert_eq!(sd.flush(), Err(Reject::NotReady));
    let (mut sd, e) = ready(&m);
    let big = e.place_read(0, 33).expect("inside");
    assert_eq!(sd.read(0, big), Err(Reject::Size));
    let one = || e.place_read(0, 1).expect("inside");
    assert_eq!(sd.read(4, one()), Err(Reject::Cell));
    sd.read(0, one()).expect("taken");
    assert_eq!(sd.flush(), Err(Reject::Busy));
    assert!(!sd.is_free());
    match next(&mut sd, &m) {
        Event::Done(c) => assert_eq!((c.kind, c.outcome), (Kind::Read(0), Outcome::Ok)),
        other => panic!("{other:?}"),
    }
    assert!(sd.is_free());
}

#[test]
fn the_table_is_read_with_single_blocks_only() {
    let m = Model::new(Setup::default());
    ready(&m);
    let commands = m.commands();
    assert!(
        !commands.iter().any(|c| [18, 24, 25].contains(c)),
        "{commands:?}"
    );
    let other = Model::new(Setup::default());
    let mut sd = up(&other);
    let mut out = [0; SECTOR];
    assert_eq!(CardRead::read(&mut sd, 1 << 22, &mut out), Err(DeviceError));
    assert_eq!(CardRead::read(&mut sd, 7, &mut out), Ok(()));
    // A read that meets the end of the driver still tells the owner.
    other.pull_card();
    assert_eq!(CardRead::read(&mut sd, 7, &mut out), Err(DeviceError));
    assert_eq!(failed(&mut sd, &other), Failure::CardGone);
}

#[test]
fn the_card_says_its_size_and_features() {
    // C_SIZE 0x1234 in the layout of version 2.0.
    assert_eq!(
        card::csd_sectors([0, 0x1234 << 8, 9 << 8, 1 << 22]),
        Some(0x1235 * 1024)
    );
    assert_eq!(card::csd_sectors([0, 0, 9 << 8, 0]), None);
    assert_eq!(card::csd_sectors([0, 0, 9 << 8, 2 << 22]), None);
    assert_eq!(card::csd_sectors([0, 0, 10 << 8, 1 << 22]), None);
    let scr = Scr::parse(&[0x00, 0x35, 0x80, 0x43, 0, 0, 0, 0]);
    assert_eq!(
        scr,
        Some(Scr {
            switch: false,
            wide: true,
            extension: false
        })
    );
    assert_eq!(Scr::parse(&[0x12, 0, 0, 0, 0, 0, 0, 0]), None);
    let mut status = [0; 64];
    status[13] = 3;
    status[16] = 1;
    let s = Switch::parse(&status);
    assert_eq!((s.supported, s.selected, s.busy), (true, true, false));
    status[17] = 1;
    status[29] = 2;
    assert!(Switch::parse(&status).busy);
}

#[test]
fn an_extension_page_that_lies_names_no_function() {
    let mut page = [0u8; SECTOR];
    page[4] = 0xFF;
    // A pointer to itself, one backwards and one past the page.
    for next in [16u16, 2, 0x3F0] {
        page[16] = 1;
        page[16 + 0x28..16 + 0x2A].copy_from_slice(&next.to_le_bytes());
        assert_eq!(card::find_function(&page, card::SFC_PERFORMANCE), None);
    }
    page[16] = 2;
    assert_eq!(card::find_function(&page, card::SFC_PERFORMANCE), None);
    page[16 + 0x2A] = 1;
    page[16 + 0x2C..16 + 0x30].copy_from_slice(&0x003F_FFFFu32.to_le_bytes());
    assert_eq!(
        card::find_function(&page, card::SFC_PERFORMANCE),
        Some((0xF, 0x1_FFFF))
    );
    assert_eq!(card::read_extension(2, 260, 1), (2 << 27) | (260 << 9));
}

/// `ERROR` of a card status.
const CARD_ERROR: u32 = 1 << 19;

#[test]
fn an_error_the_card_tells_once_fails_a_flush() {
    let m = Model::new(Setup::default());
    let (mut sd, e) = ready(&m);
    let data = pattern(3, SECTOR);
    // The flush that reads it.
    assert_eq!(write(&mut sd, &m, &e, 0, 0, &data), Outcome::Ok);
    m.faults(|f| f.late_error = CARD_ERROR);
    assert_eq!(flush(&mut sd, &m), Outcome::Io, "an error was swallowed");
    assert_eq!(flush(&mut sd, &m), Outcome::Ok);
    // The recovery of a read reads it.
    m.faults(|f| {
        f.response_crc = vec![(17, 1)];
        f.late_error = CARD_ERROR;
    });
    assert_eq!(read(&mut sd, &m, &e, 0, 0, 1).0, Outcome::Ok);
    assert_eq!(flush(&mut sd, &m), Outcome::Io, "an error was swallowed");
    assert_eq!(flush(&mut sd, &m), Outcome::Ok);
    // A write that is written again leaves nothing owed.
    m.faults(|f| f.program_fails = 1);
    assert_eq!(write(&mut sd, &m, &e, 0, 0, &data), Outcome::Ok);
    assert_eq!(flush(&mut sd, &m), Outcome::Ok);
    // A write that ends in `Io` does.
    m.faults(|f| {
        f.late_error = CARD_ERROR;
        f.response_crc = vec![(24, u32::MAX)];
    });
    assert_eq!(write(&mut sd, &m, &e, 0, 0, &data), Outcome::Io);
    m.faults(|f| f.response_crc.clear());
    assert_eq!(flush(&mut sd, &m), Outcome::Io);
}

#[test]
fn what_the_last_stop_left_in_the_response_is_no_part_of_the_card() {
    let m = Model::new(Setup::default());
    let (mut sd, e) = ready(&m);
    // `OUT_OF_RANGE` in the answer to Auto CMD12 stays above the next 136-bit response.
    m.faults(|f| f.stop_error = 1 << 31);
    assert_eq!(read(&mut sd, &m, &e, 0, 0, 2).0, Outcome::Ok);
    m.lose_power();
    assert_eq!(
        read(&mut sd, &m, &e, 0, 0, 1).0,
        Outcome::Ok,
        "the same card was taken for another"
    );
}

#[test]
fn an_error_in_the_answer_to_the_stop_writes_the_blocks_again() {
    let m = Model::new(Setup::default());
    let (mut sd, e) = ready(&m);
    let data = pattern(4, 4 * SECTOR);
    m.faults(|f| f.stop_error = CARD_ERROR);
    assert_eq!(write(&mut sd, &m, &e, 0, 0, &data), Outcome::Ok);
    assert_eq!(m.writes().len(), 2, "the error of the stop was not seen");
}

#[test]
fn power_lost_during_a_write_is_made_good_by_the_next_try() {
    let m = Model::new(Setup::default());
    let (mut sd, e) = ready(&m);
    let data = pattern(77, CELL);
    m.fill(0, &data);
    sd.write(0, e.place_write(0, 32).expect("inside"))
        .expect("taken");
    while m.writes().is_empty() {
        sd.poll();
    }
    m.lose_power();
    // A prefix and a torn block are on the card.
    assert!(on_card(&m, 0, CELL) != data);
    assert!(on_card(&m, 0, 8 * SECTOR) == data[..8 * SECTOR]);
    assert_eq!(outcome(&mut sd, &m), Outcome::Ok);
    assert!(on_card(&m, 0, CELL) == data);
    assert_eq!(flush(&mut sd, &m), Outcome::Io);
}
