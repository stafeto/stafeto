// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The command line of the stub.

use crate::serial::{IDLE_MAX_SECONDS, IDLE_SECONDS};

/// The program the stub debugs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Program {
    /// One that runs.
    Pid(u32),
    /// One the stub starts: the word of the command line at `at`, counted
    /// after the stub's own name, and the words after it; as the account of
    /// `doas`, or as the stub with `root`.
    Start { at: usize, root: bool },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    pub program: Program,
    pub serial: bool,
    /// The idle limit in seconds.
    pub idle: u64,
}

/// `[--serial] [--idle SECONDS] PID`, or
/// `[--serial] [--idle SECONDS] [--root] -- PROGRAM [ARGS]`.
pub fn parse<'a>(words: impl Iterator<Item = &'a str>) -> Option<Options> {
    let mut words = words.enumerate();
    let mut serial = false;
    let mut root = false;
    let mut idle = IDLE_SECONDS;
    let program = loop {
        match words.next()?.1 {
            "--serial" => serial = true,
            "--idle" => idle = words.next()?.1.parse().ok()?,
            "--root" => root = true,
            "--" => {
                let at = words.next()?.0;
                break Program::Start { at, root };
            }
            word => {
                let pid = word.parse().ok()?;
                if root || words.next().is_some() {
                    return None;
                }
                break Program::Pid(pid);
            }
        }
    };
    (1..=IDLE_MAX_SECONDS).contains(&idle).then_some(Options {
        program,
        serial,
        idle,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(line: &str) -> Option<Options> {
        parse(line.split_whitespace())
    }

    #[test]
    fn the_command_line_names_the_program_and_the_line() {
        let is = |serial, idle| {
            Some(Options {
                program: Program::Pid(42),
                serial,
                idle,
            })
        };
        assert_eq!(options("42"), is(false, IDLE_SECONDS));
        assert_eq!(options("--serial 42"), is(true, IDLE_SECONDS));
        assert_eq!(options("--serial --idle 5 42"), is(true, 5));
        assert_eq!(options("--idle 86400 42"), is(false, IDLE_MAX_SECONDS));
        for wrong in [
            "",
            "--serial",
            "42 43",
            "--idle 0 42",
            "--idle 86401 42",
            "--serial --idle x 42",
            "--other 42",
            "--root 42",
            "--",
            "--root --",
            "ls -- ls",
        ] {
            assert_eq!(options(wrong), None, "{wrong:?}");
        }
    }

    #[test]
    fn the_words_after_two_dashes_are_the_program_s() {
        let is = |at, root, serial| {
            Some(Options {
                program: Program::Start { at, root },
                serial,
                idle: IDLE_SECONDS,
            })
        };
        assert_eq!(options("-- ls"), is(1, false, false));
        assert_eq!(options("--root -- ls --root -- 42"), is(2, true, false));
        assert_eq!(options("--serial -- 42"), is(2, false, true));
    }
}
