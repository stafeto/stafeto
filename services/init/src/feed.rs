// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! How init arms and feeds the watchdog of the kernel (stafeto#998): the
//! period, the time from one feed to the next and the calls that are made
//! again. The calls are in serve.rs; everything here builds for the host too.

use abi::Error;

const S: u64 = 1_000_000_000;

/// The period of the watchdog. It stays the same for the life of the machine:
/// the other CPUs would see a shorter one only at the old deadline. The probes
/// arm a shorter one (feature `wdog-short`).
pub const PERIOD_NS: u64 = if cfg!(feature = "wdog-short") {
    10 * S
} else {
    30 * S
};

/// The time from one feed to the next: four feeds may be missed.
pub const INTERVAL_NS: u64 = PERIOD_NS / 5;

/// The instant of the last feed of the probe of a feed that stops (feature `wdog-no-feed`), on
/// the clock of the machine's uptime: a board with no console to read shows the reset a period
/// and a quarter after it.
pub const LAST_FEED_AT_NS: u64 = 4 * PERIOD_NS;

/// How often a call that answered WOULD_BLOCK is made before init gives it
/// up until the next feed.
const TRIES: usize = 4;

/// Makes `call`, and again while it answers WOULD_BLOCK: the kernel stored
/// nothing then.
pub fn until_stored<T>(mut call: impl FnMut() -> Result<T, Error>) -> Result<T, Error> {
    let tries = if cfg!(feature = "break-wdog-no-retry") {
        1
    } else {
        TRIES
    };
    let mut answer = call();
    for _ in 1..tries {
        if !matches!(answer, Err(Error::WouldBlock)) {
            break;
        }
        answer = call();
    }
    answer
}

/// Whether this build arms the watchdog. The images that ship are built with
/// the feature (xtask, armed.rs).
pub const ARMS: bool = cfg!(feature = "watchdog");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_call_that_stored_nothing_is_made_again() {
        let mut calls = 0;
        let answer = until_stored(|| {
            calls += 1;
            if calls < 3 {
                Err(Error::WouldBlock)
            } else {
                Ok(())
            }
        });
        assert_eq!((answer, calls), (Ok(()), 3));
        calls = 0;
        let answer = until_stored(|| {
            calls += 1;
            Err::<(), _>(Error::WouldBlock)
        });
        assert_eq!((answer, calls), (Err(Error::WouldBlock), TRIES));
        calls = 0;
        let answer = until_stored(|| {
            calls += 1;
            Err::<(), _>(Error::AccessDenied)
        });
        assert_eq!((answer, calls), (Err(Error::AccessDenied), 1));
    }

    #[test]
    fn four_feeds_may_be_missed() {
        assert_eq!(INTERVAL_NS * 5, PERIOD_NS);
        assert!((abi::WATCHDOG_MIN_NS..=abi::WATCHDOG_MAX_NS).contains(&PERIOD_NS));
    }
}
