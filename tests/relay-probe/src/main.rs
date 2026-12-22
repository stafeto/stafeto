// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The stand-in for `traced` in the guest test of `cwrelay` (`cargo xtask net-cwrelay`): the
//! program holds the end that sends of the channel init gives both programs and the buffer
//! mapped for writing (`proto_init::relay`). It sends the batches a `traced` would, in this
//! order: one batch the relay must send up; one past the size of the buffer, one of no bytes
//! and one message of the wrong length, each of which the relay must refuse; then a batch every
//! three seconds (and a burst of lines once /tmp/burst-go exists), so that the test sees the outcome while the endpoint is up and while it is
//! down. A closed channel (the relay ended) ends the program with a line.

#![no_std]
#![no_main]

use core::ffi::{c_char, c_int};
use proto_init::relay;
use rt::sys;

#[used]
static CRT: extern "C" fn(u64) -> u64 = posix_crt::crt_main;

unsafe extern "C" {
    fn access(path: *const c_char, mode: c_int) -> c_int;
    fn nanosleep(request: *const [i64; 2], rest: *mut [i64; 2]) -> c_int;
}

fn pause_ms(ms: i64) {
    let t = [ms / 1000, (ms % 1000) * 1_000_000];
    // SAFETY: a valid request and no remainder wanted.
    unsafe { nanosleep(&t, core::ptr::null_mut()) };
}

/// The marker of the batch of the test: the bytes the fake endpoint compares with what came.
const BATCH: &[u8] = b"\x0a\x12relay-probe-span-1";

fn outcome(code: u32) -> &'static str {
    match code {
        relay::SENT => "sent",
        relay::REFUSED => "refused",
        relay::RETRY => "retry",
        _ => "unknown",
    }
}

/// Sends `bytes` as one request; the line says what came back. False when the channel is closed.
fn ask(channel: &rt::Handle<rt::handle::Channel>, what: &str, bytes: &[u8]) -> bool {
    match sys::send(channel, bytes) {
        Ok(reply) => {
            let bytes = reply.words[0].to_le_bytes();
            let words = if reply.len == relay::MESSAGE_LEN {
                relay::words(&bytes)
            } else {
                None
            };
            match words {
                Some((_, code)) => rt::println!("relay-probe: {what}: {}", outcome(code)),
                None => rt::println!("relay-probe: {what}: a reply of {} bytes", reply.len),
            }
            true
        }
        Err(rt::abi::Error::PeerClosed) => {
            rt::println!("relay-probe: the channel is closed");
            false
        }
        Err(e) => {
            rt::println!("relay-probe: {what}: the call failed with {e:?}");
            true
        }
    }
}

#[unsafe(no_mangle)]
extern "C" fn main(_: isize, _: *mut *mut c_char, _: *mut *mut c_char) -> c_int {
    let Some(channel) = posix_crt::take_relay_channel() else {
        rt::println!("relay-probe: no channel");
        return 1;
    };
    // SAFETY: init mapped the buffer for writing before the program started.
    let buffer =
        unsafe { core::slice::from_raw_parts_mut(relay::BUFFER_AT as *mut u8, relay::BATCH_MAX) };
    buffer[..BATCH.len()].copy_from_slice(BATCH);
    rt::println!("relay-probe: starts");
    let mut number = 1u32;
    if !ask(
        &channel,
        "batch 1",
        &relay::request(number, BATCH.len() as u32),
    ) {
        return 0;
    }
    number += 1;
    if !ask(
        &channel,
        "a batch past the buffer",
        &relay::request(number, relay::BATCH_MAX as u32 + 1),
    ) {
        return 0;
    }
    number += 1;
    if !ask(&channel, "a batch of no bytes", &relay::request(number, 0)) {
        return 0;
    }
    if !ask(&channel, "a message of three bytes", &[1, 2, 3]) {
        return 0;
    }
    let mut tick = 0u32;
    let mut burst = false;
    // After /tmp/fill-go exists: 200 numbered lines on one tick, for the test
    // of a slow start of the network (more lines than the mirror holds, spread over a minute).
    let (mut filling, mut fills) = (0u32, 0u32);
    loop {
        pause_ms(3000);
        number += 1;
        // A line of the kernel's log with a number that grows: the test reads them back, in order,
        // from the logs the relay sent.
        tick += 1;
        rt::println!("relay-probe: tick {tick}");
        // SAFETY: a NUL-terminated path.
        if filling == 0 && unsafe { access(c"/tmp/fill-go".as_ptr(), 0) } == 0 {
            filling = 1;
        }
        if filling > 0 {
            filling -= 1;
            // 200 numbered lines in four groups of 50 with pauses, so that the kernel's own ring of
            // 64 records per CPU keeps them all.
            for _ in 0..4 {
                for _ in 0..50 {
                    fills += 1;
                    rt::println!("relay-probe: fill {fills}");
                }
                pause_ms(150);
            }
        }
        // SAFETY: a NUL-terminated path.
        if !burst && unsafe { access(c"/tmp/burst-go".as_ptr(), 0) } == 0 {
            burst = true;
            // More lines at once than the mirror of the console holds (64): the reader counts
            // the oldest as lost.
            for line in 0..6000 {
                rt::println!("relay-probe: burst {line}");
            }
        }
        if !ask(
            &channel,
            "a batch",
            &relay::request(number, BATCH.len() as u32),
        ) {
            return 0;
        }
    }
}
