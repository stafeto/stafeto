// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The build that only reads (the feature `read-only`), against the model: it starts the card
//! and reads it, and no command that writes reaches the card. A child of `device.rs`, so a test
//! can hand a command straight to the last gate.

use super::*;
use crate::model::{Model, Setup};
use sd_window::Extent;

fn up(m: &Model) -> Sd<&Model> {
    let config = Config {
        irq: true,
        power_when_off: false,
    };
    let mut d = Sd::new(m, config, m.table(), m.cells());
    loop {
        match d.poll() {
            Event::Up => return d,
            Event::Failed(failure) => panic!("start: {failure:?} {:?}", m.log_lines()),
            Event::Idle => m.idle(d.wake()),
            Event::Working | Event::Done(_) => {}
        }
    }
}

fn run(d: &mut Sd<&Model>, m: &Model) -> Outcome {
    loop {
        match d.poll() {
            Event::Done(c) => return c.outcome,
            Event::Failed(failure) => panic!("{failure:?}"),
            Event::Idle => m.idle(d.wake()),
            Event::Working | Event::Up => {}
        }
    }
}

#[test]
fn reads_and_a_flush_send_no_command_that_writes() {
    let m = Model::new(Setup::default());
    m.put_block(5000, [0x5A; SECTOR]);
    let mut d = up(&m);
    let card = Extent::whole_for_reading(d.info().expect("up").sectors);
    assert_eq!(d.stop_response(), None);
    d.read(1, card.place_read(4999, 8).expect("inside"))
        .expect("taken");
    assert_eq!(run(&mut d, &m), Outcome::Ok);
    assert_eq!(m.cell(1, 1024)[512..], [0x5A; SECTOR]);
    assert!(d.stop_response().is_some(), "no word after several blocks");
    d.flush().expect("taken");
    assert_eq!(run(&mut d, &m), Outcome::Ok);
    assert!(m.writes().is_empty());
    assert!(
        m.commands().iter().all(|c| READING_COMMANDS.contains(c)),
        "{:?}",
        m.commands()
    );
}

#[test]
fn a_command_that_writes_does_not_reach_the_card() {
    let m = Model::new(Setup::default());
    let mut d = up(&m);
    let sent = m.commands().len();
    // Write, erase, the registers of the card, the lock, and a data transfer to the card under
    // the number of a read.
    let data = Data {
        pa: m.cells().pa,
        size: SECTOR as u16,
        blocks: 1,
        read: false,
    };
    let mut upside_down = Cmd::new(18, 0, Response::R1);
    upside_down.data = Some(data);
    let refused = [32, 33, 38, 42, 56, 27, 49, 24, 25]
        .map(|index| Cmd::new(index, 0, Response::R1))
        .into_iter()
        .chain([upside_down]);
    for cmd in refused {
        d.issue(&cmd);
        assert_eq!(
            m.commands().len(),
            sent,
            "a command that writes reached the card: {}",
            cmd.index
        );
    }
    d.issue(&Cmd::new(13, 0, Response::R1));
    assert_eq!(m.commands().len(), sent + 1);
}
