// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The line to the debugger: standard input, read by a thread of its own and
//! handed over piece by piece, and standard output. An empty piece is the end
//! of the line.

/// The most bytes of one piece.
pub const PIECE: usize = 512;

/// The number of an interrupted call.
pub const EINTR: i32 = 4;

/// Reads the line and hands each piece over, until the line ends or `hand`
/// refuses one. The end, or an error of the line, hands an empty piece. A read
/// or a hand-over that a signal broke off is made again. The error is the one
/// of a refused hand-over: from then on the line is not read.
pub fn pump(
    mut read: impl FnMut(&mut [u8]) -> Result<usize, i32>,
    mut hand: impl FnMut(&[u8]) -> Result<(), i32>,
) -> Result<(), i32> {
    let mut piece = [0; PIECE];
    loop {
        let n = match read(&mut piece) {
            Ok(n) => n.min(PIECE),
            Err(EINTR) => continue,
            Err(_) => 0,
        };
        // Deliberate breakage `break-gdbstub-input-interrupted`: the first
        // signal on a hand-over ends the reading.
        loop {
            match hand(&piece[..n]) {
                Ok(()) => break,
                Err(EINTR) if !cfg!(feature = "break-gdbstub-input-interrupted") => {}
                Err(error) => return Err(error),
            }
        }
        if n == 0 {
            return Ok(());
        }
    }
}

/// Writes all of `bytes`; false when the line takes no more.
pub fn write_all(mut write: impl FnMut(&[u8]) -> Result<usize, i32>, mut bytes: &[u8]) -> bool {
    while !bytes.is_empty() {
        match write(bytes) {
            Ok(n @ 1..) => bytes = bytes.get(n..).unwrap_or_default(),
            Err(EINTR) => {}
            _ => return false,
        }
    }
    true
}
