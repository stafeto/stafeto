// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

use super::*;
use crate::command::Variable;
use crate::event::tests::made;
use crate::sdpcm::{CELL, CONTROL, DATA, DATA_MAX, EVENT, GLOM};

/// A link whose chip has given a window of four frames, numbered from 0.
fn link() -> Link {
    Link {
        sequence: 0,
        window: 4,
        ..Link::new()
    }
}

/// A frame of the chip with `data` on `channel` and a window.
fn framed(channel: u8, window: u8, data: &[u8]) -> Vec<u8> {
    let len = HEADER + data.len();
    let mut bytes = vec![0; len];
    sdpcm::write(bytes.first_chunk_mut().unwrap(), len, 0, channel);
    bytes[9] = window;
    bytes[HEADER..].copy_from_slice(data);
    bytes
}

fn ethernet(ethertype: u16, len: usize) -> Vec<u8> {
    let mut data = vec![0x20, 0, 0, 0];
    data.resize(4 + len, 0);
    data[16..18].copy_from_slice(&ethertype.to_be_bytes());
    data
}

fn answer(id: u16, data: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 16];
    bytes[8..12].copy_from_slice(&(u32::from(id) << 16).to_le_bytes());
    bytes.extend(data);
    bytes
}

fn send(link: &mut Link, now: u64) -> u16 {
    let mut out = [0; 512];
    let len = link
        .command(Request::Get(Variable::Address), 0, &mut out, now)
        .unwrap();
    assert_eq!(sdpcm::parse(&out[..len]).unwrap().unwrap().len, len);
    crate::le16(&out, HEADER + 10)
}

#[test]
fn a_command_gets_its_answer_cut_to_the_asked_length() {
    let mut link = link();
    let id = send(&mut link, 0);
    let bytes = framed(CONTROL, 5, &answer(id, &[7; 40]));
    let Ok(Received::Answer(Ok(data))) = link.receive(&bytes, 1) else {
        panic!("no answer");
    };
    assert_eq!(data, [7; 6]);
    assert_eq!(link.until(), None);
}

#[test]
fn one_command_is_out_and_a_stranger_is_dropped() {
    let mut link = link();
    let id = send(&mut link, 0);
    let mut out = [0; 512];
    assert_eq!(
        link.command(Request::Up, 0, &mut out, 1),
        Err(Refused::Busy)
    );
    let stranger = framed(CONTROL, 5, &answer(id.wrapping_sub(1), &[0; 6]));
    assert!(
        matches!(
            link.receive(&stranger, 1),
            Ok(Received::Dropped(Why::Stale))
        ),
        "an answer to no command was taken"
    );
    assert!(link.until().is_some());
    // A late answer of the run before fits no command of this one.
    link.reset();
    assert_ne!(send(&mut link, 2), id);
}

#[test]
fn an_answer_that_does_not_come_ends_the_run() {
    let mut link = link();
    send(&mut link, 10);
    // Other frames do not move the deadline.
    let data = framed(DATA, 5, &ethernet(0x0800, 60));
    assert!(matches!(
        link.receive(&data, ANSWER_NS),
        Ok(Received::Data(_))
    ));
    assert_eq!(
        link.check(10 + ANSWER_NS),
        Err(Fault::Answer),
        "the wait has no end"
    );
}

#[test]
fn a_fault_stays_until_the_reset() {
    let mut link = link();
    let id = send(&mut link, 0);
    assert_eq!(link.check(ANSWER_NS), Err(Fault::Answer));
    let late = framed(CONTROL, 5, &answer(id, &[0; 6]));
    assert_eq!(
        link.receive(&late, ANSWER_NS + 1).map(|_| ()),
        Err(Fault::Answer),
        "the fault was forgotten"
    );
    let mut out = [0; 512];
    assert_eq!(
        link.command(Request::Up, 0, &mut out, ANSWER_NS + 2),
        Err(Refused::Fault(Fault::Answer))
    );
    link.reset();
    assert_eq!(link.check(ANSWER_NS + 3), Ok(()));
}

#[test]
fn a_window_too_far_ahead_is_cut_to_two_frames() {
    let mut link = link();
    assert!(matches!(
        link.receive(&framed(DATA, 200, &[]), 0),
        Ok(Received::Nothing)
    ));
    assert_eq!(
        (link.credits(), link.wrong_windows()),
        (2, 1),
        "a window 200 ahead was taken"
    );
    assert!(matches!(
        link.receive(&framed(DATA, WINDOW, &[]), 0),
        Ok(Received::Nothing)
    ));
    assert_eq!((link.credits(), link.wrong_windows()), (WINDOW, 1));
}

#[test]
fn the_first_frame_goes_on_one_credit_with_the_number_255() {
    let mut link = Link::new();
    let mut out = [0; 256];
    assert_eq!(link.credits(), 1);
    link.command(Request::Up, 0, &mut out, 0).unwrap();
    assert_eq!((out[4], link.credits()), (255, 0));
    // A frame the chip sent before it took ours.
    assert!(matches!(
        link.receive(&framed(DATA, 0, &[]), 0),
        Ok(Received::Nothing)
    ));
    assert_eq!(link.wrong_windows(), 0);
}

/// A link whose window holds the one credit of a command, and data refused at `now`.
fn starving(now: u64) -> Link {
    let mut link = link();
    let mut out = [0; 256];
    for _ in 0..3 {
        link.data(&[0; 60], 0, 0, &mut out, 0).unwrap();
    }
    assert_eq!(
        link.data(&[0; 60], 0, 0, &mut out, now),
        Err(Refused::Credit)
    );
    assert_eq!(
        link.data(&[0; 60], 0, 0, &mut out, now + 1),
        Err(Refused::Credit)
    );
    assert_eq!(link.until(), Some(now + CREDIT_NS));
    link
}

#[test]
fn data_that_starves_is_dropped_and_ends_nothing() {
    let mut link = starving(5);
    assert!(!link.starved(4 + CREDIT_NS));
    assert_eq!(
        link.check(5 + CREDIT_NS),
        Ok(()),
        "a shut window for data ended the run"
    );
    assert!(link.starved(5 + CREDIT_NS));
    assert!(!link.starved(6 + CREDIT_NS));
    assert_eq!(link.until(), None);
    // The credit of the command is still there, and its answer brings the window.
    let id = send(&mut link, 6 + CREDIT_NS);
    let bytes = framed(CONTROL, 10, &answer(id, &[0; 6]));
    assert!(matches!(
        link.receive(&bytes, 7 + CREDIT_NS),
        Ok(Received::Answer(Ok(_)))
    ));
    let mut out = [0; 256];
    assert!(link.data(&[0; 60], 0, 0, &mut out, 8 + CREDIT_NS).is_ok());
}

#[test]
fn a_wait_of_data_ends_with_the_window_or_the_queue() {
    let mut link = starving(0);
    assert!(link.receive(&framed(DATA, 10, &[]), 1).is_ok());
    assert_eq!(link.until(), None);
    let mut link = starving(0);
    link.cancel_data();
    assert_eq!(link.until(), None);
    assert!(!link.starved(CREDIT_NS));
}

#[test]
fn a_window_shut_for_commands_too_ends_the_run() {
    let mut link = link();
    // A window that gives no frame at all.
    assert!(link.receive(&framed(DATA, 0, &[]), 0).is_ok());
    let mut out = [0; 256];
    assert_eq!(
        link.command(Request::Up, 0, &mut out, 5),
        Err(Refused::Credit)
    );
    link.cancel_data();
    assert_eq!(link.check(4 + CREDIT_NS), Ok(()));
    assert_eq!(link.check(5 + CREDIT_NS), Err(Fault::Credit));
}

#[test]
fn a_held_priority_waits_and_counts_for_nothing() {
    let mut link = link();
    let mut held = framed(DATA, 4, &[]);
    held[8] = 1 << 2;
    assert!(link.receive(&held, 0).is_ok());
    let mut out = [0; 256];
    assert_eq!(link.data(&[0; 60], 2, 0, &mut out, 0), Err(Refused::Flow));
    assert_eq!(link.until(), None);
    assert!(link.data(&[0; 60], 1, 0, &mut out, 0).is_ok());
}

/// A list of two slots and the frame of several it tells.
fn several() -> (Vec<u8>, Vec<u8>) {
    let first = framed(DATA, 5, &ethernet(0x0800, 60));
    let second = framed(EVENT, 5, &made(event::LINK, 0, &[]));
    let slots = [HEADER + first.len(), second.len()];
    let mut list: Vec<u8> = slots
        .iter()
        .flat_map(|&s| (s as u16).to_le_bytes())
        .collect();
    list = framed(GLOM, 5, &list);
    list[5] |= 0x80;
    let sum: usize = slots.iter().sum();
    let mut whole = framed(GLOM, 5, &[first, second].concat());
    assert_eq!(whole.len(), sum);
    whole.resize(sum.next_multiple_of(sdpcm::BLOCK), 0);
    (list, whole)
}

#[test]
fn a_frame_of_several_gives_its_parts() {
    let mut link = link();
    let (list, whole) = several();
    assert!(matches!(link.receive(&list, 0), Ok(Received::List)));
    assert_eq!(link.superframe(), Some(whole.len()));
    let Ok(Received::Several(parts)) = link.receive(&whole, 1) else {
        panic!("no parts");
    };
    let mut seen = 0;
    for part in parts {
        match (seen, link.deliver(part, 1)) {
            (0, Received::Data(frame)) => assert_eq!(frame.ethernet.len(), 60),
            (1, Received::Event(event)) => assert_eq!(event.code, event::LINK),
            (_, other) => panic!("{other:?}"),
        }
        seen += 1;
    }
    assert_eq!((seen, link.superframe()), (2, None));
}

#[test]
fn a_frame_of_several_must_fit_its_list() {
    let (list, whole) = several();
    // Each byte of the headers of the parts, changed, gives a refusal or the same parts.
    for at in 0..whole.len() {
        let mut link = link();
        link.receive(&list, 0).unwrap();
        let mut wrong = whole.clone();
        wrong[at] ^= 0x13;
        let _ = link.receive(&wrong, 0).unwrap();
        assert_eq!(link.superframe(), None);
    }
    let nested = {
        let mut whole = whole.clone();
        whole[HEADER + 5] = GLOM;
        whole
    };
    let control = {
        let mut whole = whole.clone();
        whole[HEADER + 5] = CONTROL;
        whole
    };
    for wrong in [nested, control] {
        let mut link = link();
        link.receive(&list, 0).unwrap();
        assert!(matches!(
            link.receive(&wrong, 0),
            Ok(Received::Dropped(Why::Layout(Layout::Channel)))
        ));
    }
    let mut link = link();
    link.receive(&list, 0).unwrap();
    assert_eq!(link.check(SUPERFRAME_NS), Err(Fault::Superframe));
}

#[test]
fn the_slots_of_a_list_fit_in_a_cell() {
    let slot = (CELL / 2 + 16) as u16;
    let data = [slot.to_le_bytes(), slot.to_le_bytes()].concat();
    let mut list = framed(GLOM, 5, &data);
    list[5] |= 0x80;
    let mut link = link();
    assert!(
        matches!(
            link.receive(&list, 0),
            Ok(Received::Dropped(Why::Layout(Layout::Sum)))
        ),
        "a list larger than a cell was taken"
    );
    for (data, layout) in [
        (vec![24, 0, 12], Layout::List),
        (vec![23, 0], Layout::List),
        (vec![24, 0, 11, 0], Layout::List),
        ([24, 0].repeat(33), Layout::Parts),
    ] {
        assert_eq!(List::parse(&data), Err(layout));
    }
}

#[test]
fn an_event_on_the_data_channel_is_not_an_event() {
    let mut link = link();
    let spoof = framed(DATA, 5, &made(event::LINK, 0, &[]));
    assert!(
        matches!(
            link.receive(&spoof, 0),
            Ok(Received::Dropped(Why::Unwanted))
        ),
        "a frame of the air passed for the firmware"
    );
    let real = framed(EVENT, 5, &made(event::LINK, 0, &[]));
    assert!(matches!(link.receive(&real, 0), Ok(Received::Event(_))));
    let other = framed(EVENT, 5, &made(44, 0, &[]));
    assert!(matches!(
        link.receive(&other, 0),
        Ok(Received::Dropped(Why::Unwanted))
    ));
}

#[test]
fn long_frames_of_the_air_never_end_the_run() {
    let mut link = link();
    let long = framed(DATA, 5, &ethernet(0x0800, DATA_MAX + 1));
    for i in 0..2 * VIOLATIONS as u64 {
        assert!(
            matches!(link.receive(&long, i), Ok(Received::Dropped(Why::Long))),
            "a long frame of the air counted against the chip"
        );
    }
}

#[test]
fn authentication_frames_of_the_chosen_access_point_alone_have_a_rate() {
    let mut link = link();
    let frame = framed(EVENT, 5, &made(event::AUTH_FRAME, 0, &[0; 30]));
    let unwanted = |link: &mut Link| {
        matches!(
            link.receive(&frame, 5),
            Ok(Received::Dropped(Why::Unwanted))
        )
    };
    assert!(unwanted(&mut link), "a frame outside SAE was taken");
    link.sae_start([2, 0, 0, 0, 0, 2]);
    // Frames of another station count for nothing.
    for _ in 0..2 * AUTH_FRAMES {
        assert!(unwanted(&mut link), "a frame of another station was taken");
    }
    link.sae_start([2, 0, 0, 0, 0, 1]);
    for _ in 0..AUTH_FRAMES {
        assert!(matches!(link.receive(&frame, 5), Ok(Received::Event(_))));
    }
    assert!(matches!(
        link.receive(&frame, 5),
        Ok(Received::Dropped(Why::Rate))
    ));
    assert!(matches!(
        link.receive(&frame, 1_000_000_005),
        Ok(Received::Event(_))
    ));
    link.sae_end();
    assert!(unwanted(&mut link));
}

#[test]
fn an_event_of_another_interface_is_refused() {
    let mut link = link();
    for at in [2, 4 + 70] {
        let mut data = made(event::LINK, 0, &[]);
        data[at] = 1;
        assert!(matches!(
            link.receive(&framed(EVENT, 5, &data), 0),
            Ok(Received::Dropped(Why::Unwanted))
        ));
    }
}

#[test]
fn a_list_of_too_many_frames_counts_for_nothing() {
    let mut link = link();
    let mut list = framed(GLOM, 5, &[24, 0].repeat(33));
    list[5] |= 0x80;
    for _ in 0..2 * VIOLATIONS {
        assert!(matches!(
            link.receive(&list, 0),
            Ok(Received::Dropped(Why::Layout(Layout::Parts)))
        ));
    }
    assert_eq!((link.fault(), link.superframe()), (None, None));
    // Without the abort of function 2 the joined frame arrives with no list and counts.
    let joined = framed(GLOM, 5, &[0; 24 * 33]);
    for _ in 0..VIOLATIONS - 1 {
        assert!(matches!(
            link.receive(&joined, 0),
            Ok(Received::Dropped(Why::Layout(Layout::Channel)))
        ));
    }
    assert!(link.receive(&joined, 0).is_ok());
    assert_eq!(link.fault(), Some(Fault::Layout));
}

#[test]
fn sixteen_wrong_layouts_in_a_minute_end_the_run() {
    let mut link = link();
    let mut wrong = framed(DATA, 5, &[]);
    wrong[2] ^= 1;
    // Far apart they are forgotten.
    for i in 0..40 {
        let now = i * (VIOLATION_NS / 14);
        assert!(matches!(link.peek(&wrong, now), Ok(Next::Dropped(_))));
    }
    let start = 40 * VIOLATION_NS;
    for _ in 0..VIOLATIONS - 1 {
        assert!(matches!(link.peek(&wrong, start), Ok(Next::Dropped(_))));
    }
    assert_eq!(link.fault(), None);
    assert!(link.peek(&wrong, start).is_ok());
    assert_eq!(link.fault(), Some(Fault::Layout));
}

#[test]
fn a_cut_or_changed_frame_never_panics() {
    let frame = framed(EVENT, 5, &made(event::LINK, 0, &[1, 2, 3]));
    for end in 0..frame.len() {
        let mut link = link();
        let _ = link.peek(&frame[..end], 0).unwrap();
        assert!(matches!(
            link.receive(&frame[..end], 0),
            Ok(Received::Dropped(_))
        ));
    }
    for at in 0..frame.len() {
        for value in [0, 1, 0x7f, 0xff] {
            let mut wrong = frame.clone();
            wrong[at] = value;
            let _ = link().receive(&wrong, 0);
        }
    }
    let mut out = [0; 8];
    assert_eq!(
        link().command(Request::Up, 0, &mut out, 0),
        Err(Refused::Length)
    );
    assert!(matches!(link().peek(&[0; 12], 0), Ok(Next::Nothing)));
}
