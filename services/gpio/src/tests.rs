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
    let a = p.open(A).unwrap();
    let c = p.open(C).unwrap();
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
    let a = p.open(A | B).unwrap();
    assert_eq!(p.open(B), Err(code(BUSY)));
    assert_eq!(p.open(1 << 4), Err(code(NOT_CONFIGURED)));
    assert_eq!(p.open(0), Err(code(INVALID)));
    assert_eq!(p.open(1 << 28), Err(code(INVALID)));
    p.closed(&mut m, a).unwrap();
    assert!(p.open(B).is_ok());
}

#[test]
fn a_direction_the_file_does_not_give_is_refused() {
    let (mut m, mut p) = pins(true);
    let s = p.open(A | B).unwrap();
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
    let s = p.open(A | C).unwrap();
    p.setup(&mut m, s, out(A | C, A)).unwrap();
    assert!(m.level(17) && !m.level(18));
    p.closed(&mut m, s).unwrap();
    assert_eq!((m.drives_now(17), m.drives_now(18)), (None, None));
    assert!(!m.level(17) && m.level(18), "the pulls of the file");
}

#[test]
fn events_go_to_the_holder_of_the_pin() {
    let (mut m, mut p) = pins(true);
    let (b, c) = (p.open(B).unwrap(), p.open(C).unwrap());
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
    let b = p.open(B).unwrap();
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
    let b = p.open(B).unwrap();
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
