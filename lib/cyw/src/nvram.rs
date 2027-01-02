// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The settings of a board (its NVRAM text) in the form the firmware reads at the top of its
//! memory: the lines with no comments, each ended by a zero byte, padded to whole words, and a
//! last word that holds the number of words and its complement. The layout is a fact of the
//! sources named in `NOTICE`. The values are the board's own: nothing of them is told, and a
//! fault names the number of a line alone.

/// The longest line and the largest text that are taken.
pub const LINE_MAX: usize = 256;
pub const TEXT_MAX: usize = 8 << 10;
/// A buffer of this size holds the converted form of any text that is taken.
pub const OUT_MAX: usize = TEXT_MAX + 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bad {
    /// The text is longer than [`TEXT_MAX`] or holds no line with a setting.
    Size,
    /// The line of this number, counted from 1, is too long, holds another byte than printable
    /// ASCII and tabs, or names no value.
    Line(u32),
}

/// Writes the converted form of `text` to `out` and gives its length, a multiple of 4.
pub fn convert(text: &[u8], out: &mut [u8; OUT_MAX]) -> Result<usize, Bad> {
    if text.len() > TEXT_MAX {
        return Err(Bad::Size);
    }
    let mut len = 0;
    for (number, line) in (1..).zip(text.split(|&b| b == b'\n')) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.trim_ascii().is_empty() || line.trim_ascii_start()[0] == b'#' {
            continue;
        }
        let printable = line
            .iter()
            .all(|&b| b == b'\t' || (0x20..0x7f).contains(&b));
        let named = line
            .iter()
            .position(|&b| b == b'=')
            .is_some_and(|at| at != 0);
        if line.len() > LINE_MAX || !printable || !named {
            return Err(Bad::Line(number));
        }
        out[len..len + line.len()].copy_from_slice(line);
        out[len + line.len()] = 0;
        len += line.len() + 1;
    }
    if len == 0 {
        return Err(Bad::Size);
    }
    // At least one zero byte ends the list, and the words are whole.
    let padded = (len + 1).next_multiple_of(4);
    out[len..padded].fill(0);
    let words = (padded / 4) as u32;
    let token = (words & 0xffff) | (!words << 16);
    out[padded..padded + 4].copy_from_slice(&token.to_le_bytes());
    Ok(padded + 4)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(text: &[u8]) -> Result<std::vec::Vec<u8>, Bad> {
        let mut out = [0xaa; OUT_MAX];
        convert(text, &mut out).map(|n| out[..n].to_vec())
    }

    #[test]
    fn lines_are_ended_padded_and_counted() {
        // Made-up names and values.
        let out = run(b"# a note\r\nab=1\r\n\n  \t\n  # more\ncd=22").unwrap();
        assert_eq!(&out[..12], b"ab=1\0cd=22\0\0");
        assert_eq!(out.len(), 16);
        assert_eq!(out[12..], [3, 0, 0xfc, 0xff]);
    }

    #[test]
    fn a_text_that_ends_on_a_word_still_has_its_zero() {
        let out = run(b"a=1\n").unwrap();
        assert_eq!(&out[..4], b"a=1\0");
        assert_eq!(out.len(), 12, "no zero byte ends the list");
    }

    #[test]
    fn a_bad_line_is_named_by_its_number() {
        assert_eq!(run(b"a=1\n\x01=2\n"), Err(Bad::Line(2)));
        assert_eq!(run(b"#x\nno value\n"), Err(Bad::Line(2)));
        assert_eq!(run(b"=2\n"), Err(Bad::Line(1)));
        let long = [b"a=".as_slice(), &[b'x'; LINE_MAX]].concat();
        assert_eq!(run(&long), Err(Bad::Line(1)));
        assert_eq!(run(b"# only\n"), Err(Bad::Size));
        assert_eq!(run(&std::vec![b'\n'; TEXT_MAX + 1]), Err(Bad::Size));
    }

    #[test]
    fn the_longest_text_fits_the_buffer() {
        let text = b"a=1\n".repeat(TEXT_MAX / 4);
        assert!(run(&text).is_ok());
        let text = [b"a=".as_slice(), &[b'1'; 250], b"\n"].concat().repeat(32);
        assert!(text.len() <= TEXT_MAX && run(&text).is_ok());
    }
}
