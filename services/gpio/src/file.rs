// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `/etc/gpio.conf`: a line for each pin the service gives, `17 out down`. The first word is the
//! number of the GPIO, the second what a program may make of it (`in`, `out` or `both`), the third
//! the resistor the pin has at rest (`down`, `up` or `none`). `#` begins a comment. A pin that two
//! lines name, and one of a line that does not read, is given to nobody.

use gpio_bank::{Config, PINS, Pull};

/// The most bytes of the file.
pub const MAX: usize = 2048;

/// What was wrong with a line, by its number from 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wrong {
    Pin(usize),
    Direction(usize),
    Pull(usize),
    /// More words than three.
    More(usize),
    Twice(usize),
}

/// The configuration of the file's bytes; each line that is left out goes to `say`.
pub fn read(bytes: &[u8], mut say: impl FnMut(Wrong)) -> Config {
    let mut config = Config::default();
    let mut named = 0u32;
    for (n, line) in (1..).zip(bytes.split(|&b| b == b'\n')) {
        let line = line.split(|&b| b == b'#').next().unwrap_or(line);
        let mut words = line
            .split(u8::is_ascii_whitespace)
            .filter(|w| !w.is_empty());
        let Some(first) = words.next() else { continue };
        let Some(pin) = number(first) else {
            say(Wrong::Pin(n));
            continue;
        };
        let bit = 1 << pin;
        let twice = named & bit != 0;
        named |= bit;
        let (input, output) = match words.next() {
            Some(b"in") => (true, false),
            Some(b"out") => (false, true),
            Some(b"both") => (true, true),
            _ => {
                say(Wrong::Direction(n));
                (false, false)
            }
        };
        let pull = match words.next() {
            Some(b"down") => Some(Pull::Down),
            Some(b"up") => Some(Pull::Up),
            Some(b"none") => Some(Pull::None),
            _ => {
                if input || output {
                    say(Wrong::Pull(n));
                }
                None
            }
        };
        let more = words.next().is_some();
        if more {
            say(Wrong::More(n));
        }
        if twice {
            say(Wrong::Twice(n));
        }
        config.inputs &= !bit;
        config.outputs &= !bit;
        if let Some(pull) = pull
            && !twice
            && !more
        {
            config.inputs |= u32::from(input) << pin;
            config.outputs |= u32::from(output) << pin;
            config.pulls[pin] = pull;
        }
    }
    config
}

/// A pin's number of one or two digits.
fn number(word: &[u8]) -> Option<usize> {
    if word.len() > 2 || !word.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let n = word.iter().fold(0, |n, d| 10 * n + usize::from(d - b'0'));
    (n < PINS).then_some(n)
}
