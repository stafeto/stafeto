// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The recognition of the radio chip against the model of `model`.

use super::*;
use crate::model::Model;

const MACHINE: Config = Config {
    irq: true,
    cfg: true,
};

fn raised() -> Model {
    let m = Model::sdio();
    m.raise(true);
    m
}

fn identify(m: &Model) -> (Result<Found, Failure>, u64) {
    let started = m.now();
    let result = Sdio::new(m, MACHINE).identify();
    (result, m.now() - started)
}

fn failure(set: impl FnOnce(&mut crate::model::SdioFaults)) -> (Failure, Model) {
    let m = raised();
    m.sdio_faults(set);
    let (result, took) = identify(&m);
    assert!(took < 3 * SEC, "{took} ns");
    let (clock, _) = m.clock_and_power();
    assert!(!clock, "the clock of the card runs after a failure");
    match result {
        Err(failure) => (failure, m),
        Ok(found) => panic!("recognised: {found:?}"),
    }
}

#[test]
fn the_chip_of_the_board_is_recognised() {
    let m = raised();
    let (result, _) = identify(&m);
    assert_eq!(
        result,
        Ok(Found {
            maker: 0x02D0,
            device: 0xA9BF,
            functions: 2,
            word: Word::Expected,
        }),
        "{:?}",
        m.log_lines()
    );
    assert_eq!(m.clock_and_power(), (false, true));
    assert_eq!(m.cfg(), [0x8000_3C03, 0x0000_0002]);
    let commands = m.commands();
    assert_eq!(commands[0], 5);
    assert!(
        commands.iter().all(|c| [3, 5, 7, 52].contains(c)),
        "{commands:?}"
    );
    let steps: Vec<String> = m
        .log_lines()
        .into_iter()
        .filter_map(|l| l.strip_prefix("sdio: step ").map(String::from))
        .collect();
    assert_eq!(
        steps,
        [
            "controller",
            "reset all",
            "status enables and host defaults",
            "cfg",
            "power 3.3 V",
            "400 kHz",
            "lines",
            "CMD5",
            "CMD5 until ready",
            "CMD3",
            "CMD7",
            "information structure",
            "function 1",
            "chip word",
        ]
    );
}

#[test]
fn the_bus_is_powered_again_after_a_reset_of_the_controller() {
    let (result, _) = identify(&raised());
    assert!(result.is_ok(), "{result:?}");
}

#[test]
fn a_chip_without_power_gets_no_command() {
    let m = Model::sdio();
    let (result, _) = identify(&m);
    let Err(Failure::Lines(present)) = result else {
        panic!("{result:?}");
    };
    assert_eq!(present & (PS_CMD_LEVEL | PS_DAT), 0);
    assert!(m.commands().is_empty());
    assert!(
        m.log_lines()
            .last()
            .expect("a line")
            .starts_with("sdio: failed: Lines("),
        "{:?}",
        m.log_lines()
    );
}

#[test]
fn a_card_that_never_becomes_ready_is_given_up_in_a_second() {
    let (failure, m) = failure(|f| f.never_ready = true);
    assert_eq!(failure, Failure::NotReady);
    assert!(!m.commands().contains(&3));
}

#[test]
fn one_silent_first_command_is_repeated_and_two_end_the_start() {
    let m = raised();
    m.sdio_faults(|f| f.silent_cmd5 = 1);
    assert!(identify(&m).0.is_ok(), "{:?}", m.log_lines());
    let (failure, m) = failure(|f| f.silent_cmd5 = 2);
    assert_eq!(failure, Failure::NoAnswer);
    assert_eq!(m.commands(), [5, 5]);
}

#[test]
fn a_reset_that_does_not_end_is_not_retried() {
    let m = raised();
    m.faults(|f| f.reset_stuck = true);
    let (result, took) = identify(&m);
    assert_eq!(result, Err(Failure::ResetStuck));
    assert!(took < SEC / 5, "{took} ns");
    assert!(m.commands().is_empty());
}

#[test]
fn another_maker_gets_no_write() {
    // The model panics on a write of the window of a function that is off.
    let (failure, _) = failure(|f| f.cis[6] = 0x11);
    assert_eq!(
        failure,
        Failure::Other {
            maker: 0x0211,
            device: 0xA9BF
        }
    );
}

#[test]
fn an_information_structure_without_a_maker_is_walked_to_a_bound() {
    for cis in [std::vec![0u8; 0x8000], std::vec![0x15, 0].repeat(200)] {
        let (failure, _) = failure(|f| f.cis = cis);
        assert_eq!(failure, Failure::Structure);
    }
}

#[test]
fn another_chip_word_is_an_open_question() {
    let m = raised();
    m.sdio_faults(|f| f.chip = 0x1541_4345);
    let (result, _) = identify(&m);
    assert_eq!(
        result.expect("recognised by its structure").word,
        Word::Other([0x45, 0x43, 0x41, 0x15])
    );
}

#[test]
fn a_flag_of_the_card_a_dead_function_and_a_stuck_block_are_told() {
    assert_eq!(failure(|f| f.error_flag = true).0, Failure::Flags(0x0800));
    assert_eq!(failure(|f| f.function_stuck = true).0, Failure::Function);
    let (failure, m) = failure(|f| f.cfg_stuck = true);
    assert_eq!(
        failure,
        Failure::Cfg {
            present: 0x4000_3C03,
            mode: 0
        }
    );
    assert!(!m.clock_and_power().1);
}
