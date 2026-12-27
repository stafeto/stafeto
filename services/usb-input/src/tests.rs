// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use super::*;
use proto_input::{BTN_LEFT, RING};

fn keys(codes: &[u8]) -> [u8; 8] {
    let mut report = [0; 8];
    report[2..2 + codes.len()].copy_from_slice(codes);
    report
}

/// HID usages of `a` and `b`; their Linux codes are 30 and 48.
const A: u8 = 4;
const B: u8 = 5;

fn read(focus: &mut Focus, label: u64) -> Vec<Event> {
    let mut out = [Event::default(); RING];
    let (n, _) = focus.read(label, &mut out).expect("the focus");
    out[..n].to_vec()
}

fn rig() -> (Focus, Inputs, u64) {
    let mut focus = Focus::new();
    let mut inputs = Inputs::new(&focus);
    let label = focus.grant();
    inputs.feed(&mut focus);
    (focus, inputs, label)
}

fn down(code: u16) -> Event {
    Event::key(code, true)
}

fn up(code: u16) -> Event {
    Event::key(code, false)
}

#[test]
fn a_key_held_by_two_keyboards_is_pressed_and_released_once() {
    let (mut focus, mut inputs, label) = rig();
    inputs.attached(0, 0, 0, Boot::Keyboard);
    inputs.attached(1, 3, 0, Boot::Keyboard);
    inputs.report(&mut focus, 0, 0, 0, &keys(&[A]));
    inputs.report(&mut focus, 1, 3, 0, &keys(&[A]));
    assert_eq!(read(&mut focus, label), [down(30)]);
    inputs.report(&mut focus, 0, 0, 0, &keys(&[]));
    assert_eq!(
        read(&mut focus, label),
        [],
        "released with a keyboard holding it"
    );
    inputs.report(&mut focus, 1, 3, 0, &keys(&[]));
    assert_eq!(read(&mut focus, label), [up(30)]);
}

#[test]
fn a_device_that_leaves_releases_what_it_held() {
    let (mut focus, mut inputs, label) = rig();
    inputs.attached(0, 1, 0, Boot::Keyboard);
    inputs.attached(0, 2, 0, Boot::Keyboard);
    inputs.report(&mut focus, 0, 1, 0, &keys(&[A]));
    inputs.report(&mut focus, 0, 2, 0, &keys(&[B]));
    assert_eq!(read(&mut focus, label), [down(30), down(48)]);
    assert!(
        inputs.detached(&mut focus, 0, 1),
        "the key of the keyboard that left stayed down"
    );
    assert_eq!(read(&mut focus, label), [up(30)]);
}

#[test]
fn a_report_of_a_device_that_never_attached_or_left_says_nothing() {
    let (mut focus, mut inputs, label) = rig();
    assert!(!inputs.report(&mut focus, 0, 0, 0, &keys(&[A])));
    inputs.attached(0, 0, 0, Boot::Keyboard);
    inputs.detached(&mut focus, 0, 0);
    assert!(!inputs.report(&mut focus, 0, 0, 0, &keys(&[A])));
    for (c, d, i) in [
        (CONTROLLERS, 0, 0),
        (0, DEVICES as u8, 0),
        (0, 0, INTERFACES as u8),
    ] {
        inputs.attached(c, d, i, Boot::Keyboard);
        assert!(!inputs.report(&mut focus, c, d, i, &keys(&[A])));
    }
    assert_eq!(read(&mut focus, label), []);
}

#[test]
fn a_mouse_moves_before_it_presses() {
    let (mut focus, mut inputs, label) = rig();
    inputs.attached(0, 0, 1, Boot::Mouse);
    assert!(inputs.report(&mut focus, 0, 0, 1, &[1, 5, 0xfd]));
    let rel = |code, value| Event {
        kind: EV_REL,
        code,
        value,
    };
    assert_eq!(
        read(&mut focus, label),
        [rel(REL_X, 5), rel(REL_Y, -3), down(BTN_LEFT)]
    );
    inputs.report(&mut focus, 0, 0, 1, &[0, 0, 0]);
    assert_eq!(read(&mut focus, label), [up(BTN_LEFT)]);
}

#[test]
fn a_short_report_is_dropped_and_counted() {
    let (mut focus, mut inputs, label) = rig();
    inputs.attached(0, 0, 0, Boot::Keyboard);
    inputs.attached(0, 1, 0, Boot::Mouse);
    inputs.report(&mut focus, 0, 0, 0, &[0, 0, A]);
    inputs.report(&mut focus, 0, 1, 0, &[1, 1]);
    assert_eq!((inputs.short(), read(&mut focus, label)), (2, vec![]));
}

#[test]
fn a_new_holder_is_told_nothing_of_the_keys_already_down() {
    let mut focus = Focus::new();
    let mut inputs = Inputs::new(&focus);
    inputs.attached(0, 0, 0, Boot::Keyboard);
    inputs.report(&mut focus, 0, 0, 0, &keys(&[A]));
    let label = focus.grant();
    inputs.feed(&mut focus);
    inputs.report(&mut focus, 0, 0, 0, &keys(&[A, B]));
    assert_eq!(read(&mut focus, label), [down(48)]);
}

#[test]
fn the_plan_takes_what_init_gives_and_nothing_else() {
    let own = |words: &[u32]| {
        let mut own = 0x4000_0000u64.to_le_bytes().to_vec();
        own.extend(words.iter().flat_map(|w| w.to_le_bytes()));
        own
    };
    let plan = Plan::read(&own(&[2, 0x40, 0, 0x4000])).expect("a plan");
    assert_eq!(
        (plan.dma, plan.count, plan.caplength, plan.registers),
        (0x4000_0000, 2, 0x40, [0, 0x4000])
    );
    assert_eq!(Plan::read(&own(&[1, 0x20, 0])).map(|p| p.count), Some(1));
    for bad in [&[0, 0x40][..], &[3, 0x40, 0, 0, 0], &[2, 0x40, 0]] {
        assert_eq!(Plan::read(&own(bad)), None, "{bad:?}");
    }
    assert_eq!(Plan::read(&[0; 24]), None, "no address of the object");
}

#[test]
fn a_port_says_one_thing_once_a_minute() {
    let mut limit = Limit::new();
    assert_eq!(limit.pass(0, 1, Kind::OverCurrent, 1000), Some(0));
    for t in 0..5 {
        assert_eq!(
            limit.pass(0, 1, Kind::OverCurrent, 2000 + t),
            None,
            "a port that stays over current filled the console"
        );
    }
    assert_eq!(limit.pass(0, 1, Kind::Muted, 2000), Some(0));
    assert_eq!(limit.pass(1, 1, Kind::OverCurrent, 2000), Some(0));
    assert_eq!(limit.pass(0, 2, Kind::OverCurrent, 2000), Some(0));
    assert_eq!(
        limit.pass(0, 1, Kind::OverCurrent, 1000 + QUIET_MS),
        Some(5)
    );
}

#[test]
fn many_ports_that_complain_are_held_to_the_entries_there_are() {
    let mut limit = Limit::new();
    let said = (0..200u8)
        .filter(|&port| limit.pass(0, port, Kind::Muted, 0).is_some())
        .count();
    assert_eq!(said, ENTRIES);
    assert_eq!(limit.pass(0, 199, Kind::Muted, QUIET_MS), Some(0));
}
