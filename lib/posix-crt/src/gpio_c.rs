// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The C functions of the pins, exported from libc.so (`<stafeto/gpio.h>`). Each is the layer's call
//! (`posix_abi::gpio`) with the errno set as C expects.

use crate::fast_c::fail;
use core::ffi::c_int;
use posix_abi::constants::EINVAL;
use posix_abi::gpio;

/// `struct stafeto_gpio_event`.
#[repr(C)]
pub struct Event {
    time_ns: u64,
    rises: u32,
    falls: u32,
    levels: u32,
    reserved: u32,
}

/// `STAFETO_GPIO_EVENTS`.
const EVENTS: usize = 32;

fn done(result: Result<(), i32>) -> c_int {
    result.map_or_else(fail, |()| 0)
}

/// # Safety
/// `out` is null or writable.
unsafe fn store(result: Result<u32, i32>, out: *mut u32) -> c_int {
    match result {
        Ok(levels) => {
            if !out.is_null() {
                // SAFETY: the caller's promise.
                unsafe { out.write(levels) };
            }
            0
        }
        Err(errno) => fail(errno),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn stafeto_gpio_open(pins: u32) -> c_int {
    gpio::open(pins).unwrap_or_else(fail)
}

#[unsafe(no_mangle)]
pub extern "C" fn stafeto_gpio_close(set: c_int) -> c_int {
    done(gpio::close(set))
}

#[unsafe(no_mangle)]
pub extern "C" fn stafeto_gpio_setup(
    set: c_int,
    pins: u32,
    direction: c_int,
    levels: u32,
    pull: c_int,
) -> c_int {
    let (output, Ok(pull)) = (direction == 1, u32::try_from(pull)) else {
        return fail(EINVAL);
    };
    if !matches!(direction, 0 | 1) {
        return fail(EINVAL);
    }
    done(gpio::setup(set, pins, output, levels, pull))
}

#[unsafe(no_mangle)]
pub extern "C" fn stafeto_gpio_write(set: c_int, pins: u32, levels: u32) -> c_int {
    done(gpio::write(set, pins, levels))
}

/// # Safety
/// `levels` is null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stafeto_gpio_read(set: c_int, levels: *mut u32) -> c_int {
    // SAFETY: the caller's promise.
    unsafe { store(gpio::read(set), levels) }
}

/// # Safety
/// `after` is null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stafeto_gpio_exchange(
    set: c_int,
    pins: u32,
    levels: u32,
    after: *mut u32,
) -> c_int {
    // SAFETY: the caller's promise.
    unsafe { store(gpio::exchange(set, pins, levels), after) }
}

/// # Safety
/// `levels` is null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stafeto_gpio_watch(
    set: c_int,
    rises: u32,
    falls: u32,
    levels: *mut u32,
) -> c_int {
    // SAFETY: the caller's promise.
    unsafe { store(gpio::watch(set, rises, falls), levels) }
}

#[unsafe(no_mangle)]
pub extern "C" fn stafeto_gpio_wait(set: c_int, timeout_ns: u64) -> c_int {
    done(gpio::wait(set, timeout_ns))
}

/// # Safety
/// `events` has room for `STAFETO_GPIO_EVENTS`; `lost` is null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stafeto_gpio_events(
    set: c_int,
    events: *mut Event,
    lost: *mut c_int,
) -> c_int {
    if events.is_null() {
        return fail(EINVAL);
    }
    let mut count = 0;
    let read = gpio::events(set, |e| {
        if count < EVENTS {
            // SAFETY: the caller's room, and `count` stays in it.
            unsafe {
                events.add(count).write(Event {
                    time_ns: e.time_ns,
                    rises: e.rises,
                    falls: e.falls,
                    levels: e.levels,
                    reserved: 0,
                });
            }
            count += 1;
        }
    });
    match read {
        Ok(some) => {
            if !lost.is_null() {
                // SAFETY: the caller's promise.
                unsafe { lost.write(some.into()) };
            }
            count as c_int
        }
        Err(errno) => fail(errno),
    }
}
