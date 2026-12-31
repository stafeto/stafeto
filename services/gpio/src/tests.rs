// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use super::file::Wrong;
use super::*;
use gpio_bank::model::Model;

const A: u32 = 1 << 17;
const B: u32 = 1 << 27;
const C: u32 = 1 << 18;
const FILE: &[u8] = b"# the wires\n17 out down\n27 in down # from 17\n\n18\tboth  up\n";

fn pins(edges: bool) -> (Model, Pins) {
    let mut model = Model::new();
    let config = file::read(FILE, |w| panic!("{w:?}"));
    let bank = Bank::start(&mut model, config).unwrap();
    (model, Pins::new(bank, edges))
}

fn out(pins: u32, levels: u32) -> Setup {
    Setup {
        pins,
        output: true,
        levels,
        pull: proto_gpio::Pull::Configured,
    }
}

#[test]
fn the_file_gives_its_pins_and_no_other() {
    let config = file::read(FILE, |w| panic!("{w:?}"));
    assert_eq!((config.inputs, config.outputs), (B | C, A | C));
    assert_eq!((config.pulls[17], config.pulls[18]), (Pull::Down, Pull::Up));
    assert_eq!(file::read(b"", |_| panic!()).pins(), 0);
}

#[test]
fn a_line_that_does_not_read_gives_no_pin_and_is_told() {
    let bytes =
        b"28 out down\nx in up\n4 inout up\n5 in\n6 in up now\n7 out down\n7 in down\n8 in up";
    let mut wrong = Vec::new();
    let config = file::read(bytes, |w| wrong.push(w));
    assert_eq!(config.pins(), 1 << 8);
    assert_eq!(
        wrong,
        [
            Wrong::Pin(1),
            Wrong::Pin(2),
            Wrong::Direction(3),
            Wrong::Pull(4),
            Wrong::More(5),
            Wrong::Twice(7),
        ]
    );
    // A third line for the pin does not give it either.
    let config = file::read(b"7 in up\n7 in up\n7 in up", |_| {});
    assert_eq!(config.pins(), 0);
}

#[test]
fn a_session_reaches_its_own_pins_alone() {
    let (mut m, mut p) = pins(true);
    let a = p.open(A, false).unwrap();
    let c = p.open(C, false).unwrap();
    p.setup(&mut m, a, out(A, 0)).unwrap();
    p.setup(&mut m, c, out(C, C)).unwrap();
    let foreign = Err(code(FOREIGN));
    assert_eq!(p.write(&mut m, a, A | C, 0), foreign, "another's pin");
    assert_eq!(p.setup(&mut m, a, out(C, 0)), foreign);
    assert_eq!(p.watch(&mut m, a, C, 0), Err(code(FOREIGN)));
    assert_eq!(p.write(&mut m, 5, 0, 0), foreign, "no such session");
    assert!(m.level(18), "nothing changed");
    assert_eq!(p.read(&mut m, a), Ok(0), "the level of a foreign pin");
    assert_eq!(p.read(&mut m, c), Ok(C));
}

#[test]
fn a_pin_has_one_session_at_a_time() {
    let (mut m, mut p) = pins(true);
    let a = p.open(A | B, false).unwrap();
    assert_eq!(p.open(B, false), Err(code(BUSY)));
    assert_eq!(p.open(1 << 4, false), Err(code(NOT_CONFIGURED)));
    assert_eq!(p.open(0, false), Err(code(INVALID)));
    assert_eq!(p.open(1 << 28, false), Err(code(INVALID)));
    p.closed(&mut m, a).unwrap();
    assert!(p.open(B, false).is_ok());
}

#[test]
fn a_direction_the_file_does_not_give_is_refused() {
    let (mut m, mut p) = pins(true);
    let s = p.open(A | B, false).unwrap();
    assert_eq!(p.setup(&mut m, s, out(B, B)), Err(code(NOT_CONFIGURED)));
    assert_eq!(m.drives_now(27), None);
    assert_eq!(
        p.write(&mut m, s, A, A),
        Err(code(INVALID)),
        "no output yet"
    );
}

#[test]
fn the_end_of_a_holder_brings_its_pins_to_rest() {
    let (mut m, mut p) = pins(true);
    let s = p.open(A | C, false).unwrap();
    p.setup(&mut m, s, out(A | C, A)).unwrap();
    assert!(m.level(17) && !m.level(18));
    p.closed(&mut m, s).unwrap();
    assert_eq!((m.drives_now(17), m.drives_now(18)), (None, None));
    assert!(!m.level(17) && m.level(18), "the pulls of the file");
}

#[test]
fn events_go_to_the_holder_of_the_pin() {
    let (mut m, mut p) = pins(true);
    let (b, c) = (p.open(B, false).unwrap(), p.open(C, false).unwrap());
    assert_eq!(p.watch(&mut m, b, B, B), Ok(0));
    assert_eq!(p.watch(&mut m, c, C, C), Ok(C));
    let edges = Edges {
        rises: B,
        falls: 0,
        levels: B | C,
    };
    assert_eq!(p.told(edges, 70), 1 << b);
    let (events, lost) = p.events(b).unwrap();
    let want = Event {
        time_ns: 70,
        rises: B,
        falls: 0,
        levels: B,
    };
    assert_eq!((events.collect::<Vec<_>>(), lost), (vec![want], false));
    p.read_done(b);
    assert_eq!(p.events(b).unwrap().0.len(), 0);
    assert_eq!(p.events(c).unwrap().0.len(), 0);
}

#[test]
fn a_full_ring_drops_the_oldest_and_says_so() {
    let (mut m, mut p) = pins(true);
    let b = p.open(B, false).unwrap();
    p.watch(&mut m, b, B, B).unwrap();
    for n in 0..RING as u64 + 3 {
        let edges = Edges {
            rises: B,
            falls: B,
            levels: 0,
        };
        p.told(edges, n);
    }
    let (events, lost) = p.events(b).unwrap();
    let times: Vec<_> = events.map(|e| e.time_ns).collect();
    assert!(lost && times.iter().copied().eq(3..RING as u64 + 3));
    p.read_done(b);
    assert!(!p.events(b).unwrap().1);
}

#[test]
fn a_bank_with_no_interrupt_has_levels_and_no_edges() {
    let (mut m, mut p) = pins(false);
    let b = p.open(B, false).unwrap();
    assert_eq!(p.watch(&mut m, b, B, 0), Err(code(NO_EDGES)));
    assert_eq!(p.watch(&mut m, b, 0, 0), Ok(0));
    m.outside(27, Some(true));
    assert_eq!(p.read(&mut m, b), Ok(B));
}

#[test]
fn a_label_names_its_place() {
    for n in 0..HOLDERS {
        assert_eq!(place(label(n)), Some(n));
    }
    assert_eq!((place(0), place(label(HOLDERS))), (None, None));
}

#[test]
fn root_and_the_group_of_the_pins_may_open_them() {
    let group = proto_gpio::GROUP;
    assert!(may_open(0, 0, &[]) && may_open(1000, group, &[]));
    assert!(may_open(1000, 100, &[10, group]));
    assert!(!may_open(1000, 100, &[10]) && !may_open(1000, 0, &[0]));
}

/// A session of a program of init's with GPIO17 driven, lent to the band.
fn lent(m: &mut Model, p: &mut Pins, place: &band::Place) -> (usize, band::Lent) {
    let s = p.open(A | B, false).unwrap();
    p.setup(m, s, out(A, 0)).unwrap();
    p.lend(s, place).unwrap();
    (s, place.take().unwrap())
}

#[test]
fn a_session_lent_to_the_band_reads_and_waits_and_changes_nothing() {
    let (mut m, mut p) = pins(true);
    let place = band::Place::new();
    let (s, mut band) = lent(&mut m, &mut p, &place);
    let busy = Err(code(BUSY));
    assert_eq!(p.write(&mut m, s, A, A), busy);
    assert_eq!(p.setup(&mut m, s, out(A, A)), busy);
    assert_eq!(p.exchange(&mut m, s, A, A), Err(code(BUSY)));
    assert_eq!(p.lend(s, &place), busy, "a second session of the band");
    assert!(band.write(&mut m, A, A));
    assert_eq!(p.read(&mut m, s), Ok(A));
    assert_eq!(p.watch(&mut m, s, B, B), Ok(A));
    // Another session is not concerned.
    let c = p.open(C, false).unwrap();
    p.setup(&mut m, c, out(C, C)).unwrap();
    assert_eq!(p.lend(c, &place), busy, "one session of the band in all");
}

#[test]
fn a_process_never_gets_the_session_of_the_band() {
    let (_, mut p) = pins(true);
    let place = band::Place::new();
    let s = p.open(A, true).unwrap();
    assert_eq!(p.lend(s, &place), Err(code(NOT_ALLOWED)));
    assert_eq!(place.take(), None);
}

/// The session of the band ends first: the pins are at rest, and the first session has them.
#[test]
fn the_pins_come_back_from_the_band_at_rest() {
    let (mut m, mut p) = pins(true);
    let place = band::Place::new();
    let (s, mut band) = lent(&mut m, &mut p, &place);
    band.write(&mut m, A, A);
    p.take_back(&mut m, &place).unwrap();
    assert_eq!(p.write(&mut m, s, A, 0), Err(code(BUSY)), "still lent");
    assert!(band.end(&mut m));
    place.done();
    p.take_back(&mut m, &place).unwrap();
    assert_eq!(m.drives_now(17), None);
    assert_eq!(
        p.open(A, false),
        Err(code(BUSY)),
        "the first session holds them"
    );
    assert_eq!(p.write(&mut m, s, A, A), Err(code(INVALID)), "set up anew");
    p.setup(&mut m, s, out(A, 0)).unwrap();
    p.lend(s, &place).unwrap();
}

/// The first session ends first: nobody gets the pins before the band's session goes.
#[test]
fn the_pins_of_the_band_are_nobodys_while_it_lives() {
    let (mut m, mut p) = pins(true);
    let place = band::Place::new();
    let (s, mut band) = lent(&mut m, &mut p, &place);
    band.write(&mut m, A, A);
    p.closed(&mut m, s).unwrap();
    assert!(m.level(17), "the band drives on");
    assert_eq!(p.open(A, false), Err(code(BUSY)), "a pin given twice");
    assert!(band.end(&mut m));
    place.done();
    p.take_back(&mut m, &place).unwrap();
    assert_eq!(m.drives_now(17), None);
    assert!(p.open(A | B, false).is_ok());
}
