// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The image of the probe of whole lines on the console (tests/console-lines,
//! `cargo xtask console-lines`): the console's driver and six writers that
//! print lines of every length at once. Each writer is a client of init
//! with the console and no connection to any service.

use super::Record;

/// The first writer: the entropy probe's record with the console and its
/// quota, which a writer that only prints needs.
const WRITER: Record = Record {
    name: "console-lines-0",
    program: "console-lines",
    connects: &[],
    args: b"0",
    ..super::entropy::TABLE[2]
};

/// The console's driver and six writers (arguments '0' to '5').
pub const TABLE: &[Record] = &[
    super::normal::TABLE[0],
    WRITER,
    Record {
        name: "console-lines-1",
        args: b"1",
        ..WRITER
    },
    Record {
        name: "console-lines-2",
        args: b"2",
        ..WRITER
    },
    Record {
        name: "console-lines-3",
        args: b"3",
        ..WRITER
    },
    Record {
        name: "console-lines-4",
        args: b"4",
        ..WRITER
    },
    Record {
        name: "console-lines-5",
        args: b"5",
        ..WRITER
    },
];
