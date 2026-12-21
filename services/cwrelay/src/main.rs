// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cwrelay`: the reporter of an AWS instance to CloudWatch (#1012). The program is C (main.c and
//! the files beside it, libcurl with SigV4 over verified TLS); this part is what C cannot call:
//! the budget the record gives it, the console, and the channel on which `traced` hands it span
//! batches (`proto_init::relay`). relibc starts the C `main`.

#![no_std]
#![no_main]

use core::cell::UnsafeCell;
use core::ffi::{CStr, c_char, c_int, c_uint};
use proto_init::relay;
use rt::handle::{Channel, Timer};
use rt::sys::{Received, Token};
use rt::{Handle, sys};

#[used]
static CRT: extern "C" fn(u64) -> u64 = posix_crt::crt_main;

/// What the C side's single thread keeps between its calls.
struct State {
    channel: Option<Handle<Channel>>,
    timer: Option<Handle<Timer>>,
    /// The request the program has taken and not answered: its number and the token.
    held: Option<(u32, Token)>,
}

struct Cell(UnsafeCell<State>);

// SAFETY: only the C `main` thread calls the functions below.
unsafe impl Sync for Cell {}

static STATE: Cell = Cell(UnsafeCell::new(State {
    channel: None,
    timer: None,
    held: None,
}));

fn state() -> &'static mut State {
    // SAFETY: one thread calls in, one call at a time.
    unsafe { &mut *STATE.0.get() }
}

/// Binds the budget of the record (`serve`) to the main thread: 0 when it is bound, -1 when the
/// record gave none or the bind was refused.
#[unsafe(no_mangle)]
extern "C" fn relay_bind_budget() -> c_int {
    match (posix_crt::take_serve_budget(), sys::self_thread_shared()) {
        (Some(budget), Ok(thread)) if sys::thread_bind_budget(&thread, &budget).is_ok() => 0,
        _ => -1,
    }
}

/// One console line.
#[unsafe(no_mangle)]
extern "C" fn relay_say(line: *const c_char) {
    // SAFETY: the C side passes a NUL-terminated string.
    let line = unsafe { CStr::from_ptr(line) };
    rt::println!(
        "{}",
        line.to_str().unwrap_or("cwrelay: a line that is not text")
    );
}

/// Takes the channel `traced` hands its batches on; 1 when init gave one, 0 when not.
#[unsafe(no_mangle)]
extern "C" fn relay_open() -> c_int {
    let s = state();
    let Some(channel) = posix_crt::take_relay_channel() else {
        return 0;
    };
    s.timer = sys::timer_create(&channel, 1).ok();
    s.channel = Some(channel);
    1
}

/// The buffer `traced` writes the batch to, read-only here.
#[unsafe(no_mangle)]
extern "C" fn relay_buffer() -> *const u8 {
    relay::BUFFER_AT as *const u8
}

/// Waits for a batch for at most `timeout_ms`: 1 with its number and length, 0 at the timeout,
/// -1 when the channel is closed. A request the program must refuse (a wrong size, a batch past
/// the buffer, another request before the answer) is answered here with REFUSED and the wait
/// goes on.
#[unsafe(no_mangle)]
extern "C" fn relay_wait(timeout_ms: c_uint, number: *mut u32, length: *mut u32) -> c_int {
    let s = state();
    let (Some(channel), Some(timer)) = (&s.channel, &s.timer) else {
        return -1;
    };
    let Ok(now) = sys::clock_now() else {
        return -1;
    };
    let deadline = now + u64::from(timeout_ms) * 1_000_000;
    if sys::timer_set(timer, deadline).is_err() {
        return -1;
    }
    loop {
        match sys::receive(channel) {
            // The only notifications of the channel are those of its timer.
            Ok(Received::Notification { .. }) => {
                if sys::clock_now().is_ok_and(|n| n < deadline) {
                    // A leftover of an earlier wait: the timer is armed for the real deadline.
                    continue;
                }
                return 0;
            }
            Ok(Received::Message {
                len, words, token, ..
            }) => {
                let bytes: [u8; 8] = words[0].to_le_bytes();
                let asked = if len == relay::MESSAGE_LEN {
                    relay::words(&bytes)
                } else {
                    None
                };
                match asked {
                    Some((n, l)) if l as usize <= relay::BATCH_MAX && l > 0 => {
                        let _ = sys::timer_cancel(timer);
                        // SAFETY: the C side passes two words to write.
                        unsafe {
                            *number = n;
                            *length = l;
                        }
                        s.held = Some((n, token));
                        return 1;
                    }
                    other => {
                        let n = other.map_or(0, |(n, _)| n);
                        let _ = token.reply(&relay::reply(n, relay::REFUSED));
                    }
                }
            }
            Err(_) => return -1,
        }
    }
}

/// Answers the request taken by the last `relay_wait` that returned 1.
#[unsafe(no_mangle)]
extern "C" fn relay_reply(number: u32, outcome: u32) {
    if let Some((held, token)) = state().held.take() {
        let number = if held == number { number } else { held };
        let _ = token.reply(&relay::reply(number, outcome));
    }
}

/// The memory charged to the process now, in KiB (the `used` of its quota), 0 when the kernel
/// does not say.
#[unsafe(no_mangle)]
extern "C" fn relay_memory_kb() -> u64 {
    sys::process_memory(posix_abi::allocation::process()).map_or(0, |m| m.used >> 10)
}
