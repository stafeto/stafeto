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
            if let Some(wait) = served.empty_timeout {
                port.bus().advance(wait + late);
                port.end_empty_timeout();
            }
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
    let mut port = port(115_200);
    port.bus().raise_empty_timeout();
    assert!(port.bus().irq());
    let served = port.interrupt(&mut [0; FIFO]).unwrap();
    assert_eq!(
        served.empty_timeout,
        Some(347_222),
        "the line of the empty timeout stays up"
    );
    assert!(!port.bus().rts(), "RTS is up during the wait");
    assert_eq!(port.bus().now(), 0, "the driver waited itself");
    port.bus().advance(347_222);
    port.end_empty_timeout();
    assert!(!port.bus().irq(), "the line of the empty timeout stays up");
    assert_eq!(port.empty_timeouts(), 1);
    assert!(port.bus().rts());
}

/// Bytes that arrive while the driver waits out an empty timeout reach the caller.
#[test]
fn an_empty_timeout_takes_no_byte_of_the_stream() {
    let mut port = port(FAST);
    port.bus().raise_empty_timeout();
    port.bus().peer_sends(&[9, 8, 7]);
    assert_eq!(drain(&mut port, 0).as_deref(), Ok(&[9, 8, 7][..]));
    assert_eq!(port.bus().lost, 0);
}

/// An overrun that the status read of a send clears reaches the next service all the same,
/// and stays until the port is set up again.
#[test]
fn an_error_seen_by_a_send_is_not_forgotten() {
    for through_interrupt in [true, false] {
        let mut port = port(FAST);
        port.bus().rts_off_level = 40;
        port.bus().peer_sends(&long_answer()[..40]);
        port.bus().advance(1_000_000);
        assert_eq!(port.send(&[1]), 1);
        assert_eq!(port.errors().overrun, 1);
        for _ in 0..2 {
            let mut buf = [0; 64];
            let next = if through_interrupt {
                port.interrupt(&mut buf).map(|s| s.received)
            } else {
                port.receive(&mut buf)
            };
            assert_eq!(next, Err(Fault::Line), "the overrun was forgotten");
        }
        port.set_up(FAST).unwrap();
        assert_eq!(port.receive(&mut [0; 4]), Ok(0));
    }
}

/// A port that was in use is taken over with RTS down, and nothing of before stays.
#[test]
fn setting_up_again_starts_clean() {
    let mut port = port(115_200);
    port.bus().peer_speed = FAST;
    port.bus().peer_sends(&[1; 8]);
    port.bus().advance(1_000_000);
    port.bus().peer_speed = 115_200;
    port.bus().divided_with_rts = false;
    port.set_up(115_200).unwrap();
    assert!(
        !port.bus().divided_with_rts,
        "the speed changed with RTS up"
    );
    assert_eq!(port.receive(&mut [0; 16]), Ok(0));
    assert!(port.bus().rts());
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

#[test]
fn what_set_up_wrote_reads_back_and_a_register_that_holds_less_is_told() {
    let mut port = port(115_200);
    assert_eq!(port.read_back().map(|held| held[0]), Ok(52));
    port.bus().stuck_mcr = MCR_AFE;
    assert_eq!(
        port.read_back().map_err(|m| m.register),
        Err("MCR"),
        "the read back saw nothing"
    );
}

#[test]
fn a_port_that_is_off_raises_nothing() {
    let mut port = port(115_200);
    port.bus().peer_sends(&[1, 2, 3]);
    port.bus().advance(1_000_000);
    port.off();
    assert!(!port.bus().irq() && !port.bus().rts());
    let mut buf = [0; FIFO];
    assert_eq!(port.receive(&mut buf), Ok(0), "the FIFO kept its bytes");
}

#[test]
fn a_cause_the_port_does_not_have_is_a_fault() {
    let mut port = port(115_200);
    port.bus().stuck_cause = Some(0x0a);
    assert_eq!(port.interrupt(&mut [0; FIFO]), Err(Fault::Cause(0x0a)));
}
