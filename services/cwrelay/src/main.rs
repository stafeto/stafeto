// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cwrelay`: the reporter of an AWS instance to CloudWatch (#1012). The program is C (main.c and
//! the files beside it, libcurl with SigV4 over verified TLS); this part is what C cannot call:
//! the budget the record gives it, the console, and the channel on which `traced` hands it span
//! batches (`proto_init::relay`). relibc starts the C `main`.

#![no_std]
#![no_main]

mod system;
mod volume;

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
    /// The bytes of terminal output the mirror counted at the last poll.
    #[cfg(feature = "console-mirror")]
    terminal: u64,
}

struct Cell(UnsafeCell<State>);

// SAFETY: only the C `main` thread calls the functions below.
unsafe impl Sync for Cell {}

static STATE: Cell = Cell(UnsafeCell::new(State {
    channel: None,
    timer: None,
    held: None,
    #[cfg(feature = "console-mirror")]
    terminal: 0,
}));

fn state() -> &'static mut State {
    // SAFETY: one thread calls in, one call at a time.
    unsafe { &mut *STATE.0.get() }
}

/// Binds the budget of the record (`serve`) to the main thread: 0 when it is bound, -1 when the
/// record gave none or the bind was refused. With its budget bound the main thread stands at the
/// level of the record, above the ordinary programs (`levels::CWRELAY`); without one it stays
/// with them. The break `break-busy` stands there with no budget too: it is the image whose
/// record gives none (`cargo xtask net-cwrelay`), where the reporter must be caught holding
/// the CPU.
#[unsafe(no_mangle)]
extern "C" fn relay_bind_budget() -> c_int {
    match (posix_crt::take_serve_budget(), sys::self_thread_shared()) {
        (Some(budget), Ok(thread)) if sys::thread_bind_budget(&thread, &budget).is_ok() => {
            stand_at_record_level();
            0
        }
        _ => {
            if cfg!(feature = "break-busy") {
                stand_at_record_level();
            }
            -1
        }
    }
}

fn stand_at_record_level() {
    if let Err(errno) = posix_abi::sched::hold_record_level() {
        rt::println!("cwrelay: among the ordinary programs: errno {errno}");
    }
}

/// The levels of the calling thread, for the guest test: `who` 0 is the main thread, 1 a thread
/// the program made (as libcurl makes its resolver).
#[cfg(feature = "test-routes")]
#[unsafe(no_mangle)]
extern "C" fn relay_say_level(who: c_int) {
    if let Ok(i) = sys::self_thread_shared().and_then(|t| sys::thread_info(&t)) {
        rt::println!(
            "cwrelay: level of {}: base {} priority {}",
            match who {
                0 => "main",
                1 => "a made thread",
                _ => "main before its budget",
            },
            i.base,
            i.priority
        );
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

/// The seconds before the next try for the user data after `tries` tries with no answer.
#[unsafe(no_mangle)]
extern "C" fn relay_config_pause(tries: c_uint) -> c_uint {
    relay::config_pause_s(tries)
}

/// Takes the channel `traced` hands its batches on; 1 when init gave one, 0 when not.
#[unsafe(no_mangle)]
extern "C" fn relay_open() -> c_int {
    let s = state();
    let Some(channel) = posix_crt::take_relay_channel() else {
        return 0;
    };
    // The expiry of a timer is delivered at its level: below the thread's own it would wait for
    // the programs that keep the CPU busy.
    let level = sys::self_thread_shared()
        .and_then(|t| sys::thread_info(&t))
        .map_or(1, |i| i.base);
    s.timer = sys::timer_create(&channel, level).ok();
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

/// Whether this build reads the console mirror.
#[unsafe(no_mangle)]
extern "C" fn relay_console_on() -> c_int {
    c_int::from(cfg!(feature = "console-mirror"))
}

/// One poll of the console mirror: calls `offer(context, unix_ms, text, length)` for each line
/// (the text is a private copy), `offer` answers 0 for a line it refused. `unix_ms` is the
/// Unix time of the caller now, which anchors the time stamps of the lines. The counters come
/// back through `relay_console_counts`.
#[cfg(feature = "console-mirror")]
#[unsafe(no_mangle)]
extern "C" fn relay_console_poll(
    unix_ms: u64,
    offer: extern "C" fn(*mut core::ffi::c_void, u64, *const u8, usize) -> c_int,
    context: *mut core::ffi::c_void,
) {
    let anchor = trace::mirror::Anchor {
        ticks: rt::time::now(),
        unix_ms,
        hz: rt::time::frequency(),
    };
    // SAFETY: init maps the mirror read-only before this program starts, and the build that has
    // this feature has init's `uart-mirror` too.
    let page = unsafe { trace::mirror::Page::mapped() };
    let reader = reader();
    reader.poll(page, &anchor, |ms, _source, text| {
        offer(context, ms, text.as_ptr(), text.len()) != 0
    });
    state().terminal = reader.terminal(page);
}

/// The counters of the reader: lines lost (overwritten before they were read, or torn while read),
/// lines malformed, lines refused, and the bytes the terminal wrote that the feed leaves out.
#[cfg(feature = "console-mirror")]
#[unsafe(no_mangle)]
extern "C" fn relay_console_counts(out: *mut u64) {
    let r = reader();
    let s = state();
    // SAFETY: the C side passes four words.
    unsafe {
        *out = r.lost;
        *out.add(1) = r.malformed;
        *out.add(2) = r.refused;
        *out.add(3) = s.terminal;
    }
}

#[cfg(feature = "console-mirror")]
fn reader() -> &'static mut trace::mirror::Reader {
    static READER: Cell2 = Cell2(UnsafeCell::new(None));
    // SAFETY: one thread calls in.
    let slot = unsafe { &mut *READER.0.get() };
    slot.get_or_insert_with(trace::mirror::Reader::default)
}

#[cfg(feature = "console-mirror")]
struct Cell2(UnsafeCell<Option<trace::mirror::Reader>>);

// SAFETY: only the C `main` thread calls the functions above.
#[cfg(feature = "console-mirror")]
unsafe impl Sync for Cell2 {}

#[cfg(not(feature = "console-mirror"))]
#[unsafe(no_mangle)]
extern "C" fn relay_console_poll(
    _: u64,
    _: extern "C" fn(*mut core::ffi::c_void, u64, *const u8, usize) -> c_int,
    _: *mut core::ffi::c_void,
) {
}

#[cfg(not(feature = "console-mirror"))]
#[unsafe(no_mangle)]
extern "C" fn relay_console_counts(out: *mut u64) {
    // SAFETY: the C side passes four words.
    unsafe { core::ptr::write_bytes(out, 0, 4) };
}
