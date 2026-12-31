// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use super::model::{Change, Model};
use super::*;

const A: usize = 17;
const B: usize = 27;
const C: usize = 18;

fn bit(pin: usize) -> u32 {
    1 << pin
}

fn config() -> Config {
    let mut pulls = [Pull::None; PINS];
    pulls[A] = Pull::Down;
    pulls[B] = Pull::Down;
    pulls[C] = Pull::Up;
    Config {
        inputs: bit(B) | bit(C),
        outputs: bit(A) | bit(C),
        pulls,
    }
}

fn started() -> (Model, Bank) {
    let mut model = Model::new();
    let bank = Bank::start(&mut model, config()).unwrap();
    (model, bank)
}

/// The service's part: a take for each message or late look, the enables after the pause.
fn serve(model: &mut Model, bank: &mut Bank, now: &mut u64, answered: &mut u32) -> Vec<Edges> {
    let mut told = Vec::new();
    for _ in 0..40 {
        if model.messages != *answered || bank.overdue(model) {
            *answered = model.messages;
            told.push(bank.take(model, *now));
        }
        *now += PAUSE_NS;
        bank.arm(model, *now);
        overtaken(model);
    }
    told
}

#[test]
fn only_the_named_registers_are_written() {
    assert!(!allowed(Block::Pads, VOLTAGE_SELECT));
    for alias in [FLIP, SET, CLEAR] {
        assert!(!allowed(Block::Pads, alias + VOLTAGE_SELECT));
    }
    assert!(!allowed(Block::Io, status(3)) && allowed(Block::Io, ctrl(PINS - 1)));
    assert!(!allowed(Block::Io, ctrl(PINS)) && !allowed(Block::Pads, pad(PINS)));
    let (mut model, mut bank) = started();
    bank.drive(&mut model, bit(A), bit(A), Some(Pull::None))
        .unwrap();
    bank.watch(&mut model, bit(B), bit(B), bit(B));
    let mut now = 0;
    serve(&mut model, &mut bank, &mut now, &mut 0);
    bank.release(&mut model, ALL).unwrap();
    assert!(model.forbidden.is_empty(), "{:?}", model.forbidden);
}

#[test]
fn a_bank_at_another_voltage_is_left_alone() {
    let mut model = Model::new();
    model.voltage = 1;
    assert_eq!(
        Bank::start(&mut model, config()).unwrap_err(),
        Refused::Voltage(1)
    );
    assert_eq!(model.accesses, 1);
}

#[test]
fn a_pin_an_earlier_owner_drove_is_quiet_from_the_start() {
    let mut model = Model::new();
    model.left_driving(A, true);
    model.left_driving(5, true);
    Bank::start(&mut model, config()).unwrap();
    assert!(!model.level(A));
    assert_eq!(model.drives.len(), 0, "a pin drove: {:?}", model.drives);
}

#[test]
fn a_pin_at_rest_is_an_input_with_its_pull() {
    let (mut model, bank) = started();
    assert_eq!(model.drives_now(A), None);
    assert!(!model.level(A) && model.level(C));
    assert_eq!(bank.read(&mut model), bit(C), "the input is on");
    assert_eq!(model.drives.len(), 0);
}

#[test]
fn an_output_starts_at_the_level_it_was_given() {
    let (mut model, mut bank) = started();
    bank.drive(&mut model, bit(A), bit(A), Some(Pull::None))
        .unwrap();
    assert_eq!(model.drives_now(A), Some(true), "the pad lets it out");
    bank.write(&mut model, bit(A), 0);
    bank.release(&mut model, bit(A)).unwrap();
    // The level behind a pin at rest is low now.
    bank.drive(&mut model, bit(A), bit(A), Some(Pull::None))
        .unwrap();
    model.level(A);
    let drives: Vec<_> = model.drives.iter().collect();
    assert_eq!(
        drives,
        [(A, true), (A, false), (A, true)],
        "a level nobody gave"
    );
}

#[test]
fn a_pin_out_of_the_configuration_is_never_touched() {
    let (mut model, mut bank) = started();
    let before = model.accesses;
    bank.drive(&mut model, bit(4) | bit(B), ALL, Some(Pull::Up))
        .unwrap();
    bank.write(&mut model, bit(4) | bit(B), ALL);
    assert_eq!(model.drives_now(4), None);
    assert_eq!(model.drives_now(B), None, "an input of the configuration");
    assert_eq!(bank.watch(&mut model, bit(4), bit(4), bit(4)), 0);
    assert!(model.accesses - before < 4);
}

#[test]
fn a_release_turns_the_drive_off_and_leaves_the_pull() {
    let (mut model, mut bank) = started();
    bank.drive(&mut model, bit(A) | bit(C), bit(A), Some(Pull::None))
        .unwrap();
    assert!(model.level(A) && !model.level(C));
    bank.release(&mut model, bit(A) | bit(C)).unwrap();
    assert_eq!(model.drives_now(A), None, "the output is kept");
    assert!(!model.level(A) && model.level(C));
    assert_eq!(bank.driven(), 0);
}

#[test]
fn levels_of_one_write_change_together() {
    let (mut model, mut bank) = started();
    let both = bit(A) | bit(C);
    bank.drive(&mut model, both, bit(A), Some(Pull::None))
        .unwrap();
    model.level(A);
    let before = model.accesses;
    bank.write(&mut model, both, bit(C));
    assert_eq!(model.accesses - before, 1);
    assert!(!model.level(A) && model.level(C));
}

#[test]
fn an_edge_wakes_and_says_its_direction() {
    let (mut model, mut bank) = started();
    let (mut now, mut answered) = (0, 0);
    bank.watch(&mut model, bit(B), bit(B), bit(B));
    assert!(serve(&mut model, &mut bank, &mut now, &mut answered).is_empty());
    model.outside(B, Some(true));
    let told = serve(&mut model, &mut bank, &mut now, &mut answered);
    let rise = Edges {
        rises: bit(B),
        falls: 0,
        levels: bit(B),
    };
    assert_eq!(told, [rise]);
    model.outside(B, Some(false));
    let told = serve(&mut model, &mut bank, &mut now, &mut answered);
    let fall = Edges {
        rises: 0,
        falls: bit(B),
        levels: 0,
    };
    assert_eq!(told, [fall]);
}

/// The world changes before every access of a round, once and twice: the last level is told, a
/// change is told once and in its direction, and no edge comes that was not there.
#[test]
fn an_edge_at_any_moment_is_told() {
    for first in 0..16 {
        for second in first..16 {
            for twice in [false, true] {
                let (mut model, mut bank) = started();
                let (mut now, mut answered) = (0, 0);
                bank.watch(&mut model, bit(B), bit(B), bit(B));
                serve(&mut model, &mut bank, &mut now, &mut answered);
                model.outside(B, Some(true));
                let from = model.accesses;
                model.changes.push(Change {
                    at: from + first,
                    pin: B,
                    level: Some(false),
                });
                if twice {
                    model.changes.push(Change {
                        at: from + second,
                        pin: B,
                        level: Some(true),
                    });
                }
                let told = serve(&mut model, &mut bank, &mut now, &mut answered);
                let at = format!("changes before accesses {first} and {second}, twice {twice}");
                let last = told.last().expect("no edge told");
                assert_eq!(
                    last.levels,
                    model.outside_mask(),
                    "the last level, {at}: {told:?}"
                );
                // A pin that rose and fell was told of both; one that rose again of a rise.
                let rises = told.iter().filter(|e| e.rises != 0).count();
                let falls = told.iter().filter(|e| e.falls != 0).count();
                assert!(
                    (1..=1 + usize::from(twice)).contains(&rises),
                    "{at}: {told:?}"
                );
                if !twice || second > first {
                    assert_eq!(falls, 1, "a fall, {at}: {told:?}");
                }
            }
        }
    }
}

#[test]
fn a_message_that_is_lost_is_looked_for() {
    let (mut model, mut bank) = started();
    let (mut now, mut answered) = (0, 0);
    bank.watch(&mut model, bit(B), bit(B), 0);
    serve(&mut model, &mut bank, &mut now, &mut answered);
    model.lose_message = true;
    model.outside(B, Some(true));
    assert_eq!(model.messages, answered);
    let told = serve(&mut model, &mut bank, &mut now, &mut answered);
    assert_eq!(told.len(), 1, "the edge waits for ever");
}

#[test]
fn a_storm_is_served_once_a_pause_and_then_slower() {
    let (mut model, mut bank) = started();
    bank.watch(&mut model, bit(B), bit(B), bit(B));
    let (mut now, mut answered, mut takes) = (0u64, 0, Vec::new());
    bank.arm(&mut model, now);
    // The pin toggles every 10 us for 100 ms.
    for step in 0..10_000u64 {
        now = step * 10_000;
        model.outside(B, Some(step % 2 == 0));
        if model.messages != answered {
            answered = model.messages;
            bank.take(&mut model, now);
            takes.push(now);
        }
        if bank.due().is_some_and(|at| at <= now) {
            bank.arm(&mut model, now);
        }
        overtaken(&mut model);
    }
    assert!(
        takes.windows(2).all(|w| w[1] - w[0] >= PAUSE_NS),
        "two takes within a pause"
    );
    assert!(takes.len() <= 55, "{} takes in 100 ms", takes.len());
    // Another pin is served beside it at once.
    bank.watch(&mut model, bit(C), bit(C), bit(C));
    model.outside(C, Some(false));
    let told = serve(&mut model, &mut bank, &mut now, &mut answered);
    assert!(told.iter().any(|e| e.falls & bit(C) != 0));
}

#[test]
fn a_watch_within_a_pause_waits_for_its_end() {
    let (mut model, mut bank) = started();
    let mut answered = 0;
    bank.watch(&mut model, bit(B), bit(B), bit(B));
    bank.arm(&mut model, 0);
    model.outside(B, Some(true));
    overtaken(&mut model);
    assert_eq!(model.messages, 1);
    answered += 1;
    bank.take(&mut model, 5_000);
    bank.watch(&mut model, bit(C), bit(C), bit(C));
    assert_eq!(bank.due(), Some(5_000 + PAUSE_NS));
    bank.arm(&mut model, 6_000);
    model.outside(B, Some(false));
    overtaken(&mut model);
    assert_eq!(model.messages, answered, "a message within the pause");
    bank.arm(&mut model, 5_000 + PAUSE_NS);
    overtaken(&mut model);
    assert_eq!(model.messages, answered + 1);
    assert_eq!(bank.due(), None);
}

#[test]
fn a_released_pin_wakes_nobody() {
    let (mut model, mut bank) = started();
    let (mut now, mut answered) = (0, 0);
    bank.watch(&mut model, bit(B), bit(B), bit(B));
    serve(&mut model, &mut bank, &mut now, &mut answered);
    bank.release(&mut model, bit(B)).unwrap();
    model.outside(B, Some(true));
    assert!(serve(&mut model, &mut bank, &mut now, &mut answered).is_empty());
    assert_eq!(bank.due(), None);
}

#[test]
fn a_forced_line_sends_one_message_and_moves_no_pin() {
    let (mut model, bank) = started();
    bank.force(&mut model, true);
    bank.force(&mut model, false);
    assert_eq!((model.messages, model.drives.len()), (1, 0));
}

#[test]
fn a_wire_carries_the_level_of_an_output() {
    let (mut model, mut bank) = started();
    model.wires.push((A, B));
    bank.drive(&mut model, bit(A), bit(A), Some(Pull::None))
        .unwrap();
    assert_ne!(bank.read(&mut model) & bit(B), 0);
}

#[test]
fn a_reset_that_takes_its_time_leaves_the_level_right() {
    let (mut model, mut bank) = started();
    let (mut now, mut answered) = (0, 0);
    bank.watch(&mut model, bit(B), bit(B), bit(B));
    serve(&mut model, &mut bank, &mut now, &mut answered);
    model.slow_reset = true;
    for up in [true, false, true] {
        model.outside(B, Some(up));
        let told = serve(&mut model, &mut bank, &mut now, &mut answered);
        let mask = |yes: bool| if yes { bit(B) } else { 0 };
        let want = Edges {
            rises: mask(up),
            falls: mask(!up),
            levels: mask(up),
        };
        assert_eq!(
            told,
            [want],
            "a latch not yet cleared was taken for an edge"
        );
    }
}

/// Edges 5 ms apart are a signal: each is told by itself, within one pause.
#[test]
fn a_slow_signal_is_never_noise() {
    let (mut model, mut bank) = started();
    bank.watch(&mut model, bit(B), bit(B), bit(B));
    bank.arm(&mut model, 0);
    let mut answered = 0;
    for n in 1..=100u64 {
        let now = n * 5_000_000;
        model.outside(B, Some(n % 2 == 1));
        overtaken(&mut model);
        assert_eq!(model.messages, answered + 1, "edge {n} sent no message");
        answered = model.messages;
        let edges = bank.take(&mut model, now);
        assert_eq!(edges.rises != 0, n % 2 == 1);
        assert_eq!(edges.falls != 0, n % 2 == 0);
        bank.arm(&mut model, now + PAUSE_NS);
        assert_eq!(bank.due(), None, "edge {n} shut the pin");
        overtaken(&mut model);
    }
}

/// The write of the enables arrives.
fn overtaken(model: &mut Model) {
    model.read(Block::Io, PCIE_INTE);
}

/// The thread of the band flips a pin and goes. The next output starts at the level it is given.
#[test]
fn an_output_after_the_band_starts_at_the_level_it_was_given() {
    let (mut model, mut bank) = started();
    bank.drive(&mut model, bit(A), 0, None).unwrap();
    let place = band::Place::new();
    assert_eq!(place.take(), None);
    assert!(place.lend(bank.lent(bit(A) | bit(B))));
    assert!(!place.lend(bank.lent(bit(C))), "one loan at a time");
    let mut lent = place.take().unwrap();
    assert!(lent.write(&mut model, bit(A), bit(A)));
    assert_eq!(lent.read_after_write(&mut model), bit(A));
    assert!(model.level(A));
    assert!(!place.back());
    assert!(lent.end(&mut model));
    place.done();
    assert!(place.back() && !place.back(), "each loan comes back once");
    bank.returned(&mut model, bit(A) | bit(B)).unwrap();
    assert_eq!((model.drives_now(A), bank.driven()), (None, 0));
    model.drives.clear();
    bank.drive(&mut model, bit(A), 0, None).unwrap();
    model.level(A);
    let drives: Vec<_> = model.drives.iter().collect();
    assert_eq!(drives, [(A, false)], "a level the band left behind");
}

#[test]
fn the_band_reaches_the_outputs_lent_to_it_alone() {
    let (mut model, mut bank) = started();
    bank.drive(&mut model, bit(A) | bit(C), 0, None).unwrap();
    let mut lent = bank.lent(bit(A) | bit(B));
    assert_eq!((lent.pins, lent.driven), (bit(A) | bit(B), bit(A)));
    assert!(
        !lent.write(&mut model, bit(A) | bit(C), ALL),
        "another's pin"
    );
    assert!(!lent.write(&mut model, bit(B), ALL), "an input");
    assert!(!model.level(A) && !model.level(C), "nothing changed");
    model.outside(B, Some(true));
    assert_eq!(lent.read(&mut model), bit(B));
}

/// The model of the service: two threads, one wire, the edges of the band's writes.
#[test]
fn the_shared_words_of_the_model_show_the_band_and_the_bank_the_same_pins() {
    static SHARED: model::Shared = model::Shared::new((A, B));
    let mut model = Model::new();
    model.shared = Some(&SHARED);
    model.wires.push((A, B));
    let mut bank = Bank::start(&mut model, config()).unwrap();
    bank.drive(&mut model, bit(A), 0, None).unwrap();
    bank.watch(&mut model, bit(B), bit(B), bit(B));
    bank.arm(&mut model, 0);
    model.arrive();
    let mut lent = bank.lent(bit(A) | bit(B));
    let mut band = &SHARED;
    assert!(lent.write(&mut band, bit(A), bit(A)));
    assert_eq!(lent.read(&mut band), bit(A) | bit(B));
    assert_eq!(bank.read(&mut model) & bit(B), bit(B));
    assert_eq!(model.messages, 1, "the edge of the band's write");
    assert_eq!(bank.take(&mut model, 5).rises, bit(B));
    assert!(lent.end(&mut band));
    assert_eq!(model.drives_now(A), None);
}
