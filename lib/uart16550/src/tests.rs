// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use super::model::Model;
use super::regs::*;
use super::*;
use alloc::vec::Vec;

const FAST: u32 = 3_000_000;

fn port(speed: u32) -> Port<Model> {
    let mut port = Port::new(Model::new(speed));
    port.set_up(speed).unwrap();
    port
}

/// Serves the port until the other end is done and the FIFO is empty, each interrupt
/// `late` ns after its line rose.
fn drain(port: &mut Port<Model>, late: u64) -> Result<Vec<u8>, Fault> {
    let mut got = Vec::new();
    let mut quiet = 0;
    while quiet < 100 {
        if port.bus().irq() {
            quiet = 0;
            port.bus().advance(late);
            let mut buf = [0; FIFO];
            let served = port.interrupt(&mut buf)?;
            got.extend_from_slice(&buf[..served.received]);
        } else {
            quiet += u32::from(port.bus().peer_done());
            port.bus().advance(1_000);
        }
    }
    Ok(got)
}

/// An event of 255 bytes of parameters with no two bytes alike, the size of the answer to
/// Read Local Name.
fn long_answer() -> Vec<u8> {
    (1..=255).collect()
}

#[test]
fn the_divisors_of_the_speeds() {
    assert_eq!(divisor(115_200), Some(52));
    assert_eq!(divisor(1_000_000), Some(6));
    assert_eq!(divisor(1_500_000), Some(4));
    assert_eq!(divisor(3_000_000), Some(2));
    assert_eq!(divisor(921_600), None);
    assert_eq!(divisor(0), None);
    assert_eq!(divisor(12_000_000), None);
    assert_eq!(divisor(50), None);
}

#[test]
fn setting_up_asks_for_the_speed_and_the_flow_control() {
    let mut port = port(115_200);
    assert_eq!(port.bus().speed(), 115_384);
    assert!(port.bus().rts());
    assert_eq!(port.bus().read(MCR), MCR_RTS | MCR_AFE);
    assert!(port.cts());
    port.bus().peer_ready = false;
    assert!(!port.cts());
    assert_eq!(port.set_up(921_600), Err(Fault::Speed));
}

#[test]
fn a_change_of_speed_waits_for_the_last_byte() {
    let mut port = port(115_200);
    assert_eq!(port.send(&[1; 40]), FIFO);
    assert_eq!(port.send(&[1]), 0);
    assert_eq!(port.set_speed(FAST), Err(Fault::Busy));
    port.bus().advance(10_000_000);
    assert_eq!(port.bus().sent, [1; FIFO]);
    port.set_speed(FAST).unwrap();
    assert_eq!(port.bus().speed(), FAST);
    assert!(port.bus().rts());
}

#[test]
fn the_other_end_holds_transmission_by_cts() {
    let mut port = port(FAST);
    port.bus().peer_ready = false;
    assert_eq!(port.send(&[7; 3]), 3);
    port.bus().advance(1_000_000);
    assert!(port.bus().sent.is_empty() && !port.idle());
    port.want_room(true);
    assert!(!port.bus().irq());
    port.bus().peer_ready = true;
    port.bus().advance(1_000_000);
    assert_eq!(port.bus().sent, [7; 3]);
    assert!(port.interrupt(&mut [0; FIFO]).unwrap().room);
    port.want_room(false);
    assert!(!port.bus().irq());
}

#[test]
fn a_late_service_loses_no_byte() {
    let mut port = port(FAST);
    let answer = long_answer();
    for _ in 0..1000 {
        port.bus().peer_sends(&answer);
        assert_eq!(drain(&mut port, 5_000_000).as_deref(), Ok(&answer[..]));
    }
    assert_eq!(port.bus().lost, 0);
    assert_eq!(port.errors(), Errors::default());
}

/// What the measurement on the board has to settle: a port that drops RTS late, with a
/// sender that runs on, loses bytes, and the driver reports it.
#[test]
fn a_port_that_drops_rts_late_overruns() {
    let mut port = port(FAST);
    port.bus().rts_off_level = 30;
    port.bus().peer_lag = 4;
    port.bus().peer_sends(&long_answer());
    assert_eq!(drain(&mut port, 5_000_000), Err(Fault::Line));
    assert!(port.bus().lost > 0);
    assert_eq!(port.errors().overrun, 1);
}

#[test]
fn a_wrong_speed_is_an_error_of_the_line() {
    let mut port = port(115_200);
    port.bus().peer_speed = FAST;
    port.bus().peer_sends(&[1, 2, 3]);
    assert_eq!(drain(&mut port, 0), Err(Fault::Line));
    assert!(port.errors().framing > 0);
}

#[test]
fn a_timeout_with_nothing_received_ends() {
    let mut port = port(FAST);
    port.bus().raise_empty_timeout();
    assert!(port.bus().irq());
    let served = port.interrupt(&mut [0; FIFO]);
    assert_eq!(served, Ok(Serviced::default()));
    assert!(!port.bus().irq(), "the line of the empty timeout stays up");
    assert_eq!(port.empty_timeouts(), 1);
    assert!(port.bus().rts());
}

/// Bytes that arrive while the driver looks at an empty timeout reach the caller.
#[test]
fn an_empty_timeout_takes_no_byte_of_the_stream() {
    let mut port = port(FAST);
    port.bus().raise_empty_timeout();
    port.bus().peer_sends(&[9, 8, 7]);
    assert_eq!(drain(&mut port, 0).as_deref(), Ok(&[9, 8, 7][..]));
    assert_eq!(port.bus().lost, 0);
}

#[test]
fn a_short_buffer_keeps_the_interrupt_up() {
    let mut port = port(FAST);
    port.bus().peer_sends(&[1, 2, 3, 4]);
    port.bus().advance(100_000);
    let mut buf = [0; 3];
    assert_eq!(port.interrupt(&mut buf).unwrap().received, 3);
    port.bus().advance(100_000);
    assert!(port.bus().irq());
    assert_eq!(port.interrupt(&mut buf).unwrap().received, 1);
    assert_eq!(buf[0], 4);
}
