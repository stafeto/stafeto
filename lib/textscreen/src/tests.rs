// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use crate::cell::palette;
use crate::font::{LARGE, SMALL};
use crate::{BACKGROUND, Cell, FOREGROUND, Format, Layout, Screen, UNDERLINE};

fn screen(cols: usize, rows: usize) -> Screen<'static> {
    let cells = vec![Cell::BLANK; Screen::cells_needed(cols, rows)].leak();
    Screen::new(cols, rows, cells).unwrap()
}

fn put(s: &mut Screen, bytes: &str) {
    s.feed(bytes.as_bytes(), usize::MAX, &mut |_| {});
}

fn after(cols: usize, rows: usize, bytes: &str) -> Screen<'static> {
    let mut s = screen(cols, rows);
    put(&mut s, bytes);
    s
}

/// The text of the screen, one string per row without its trailing spaces.
fn text(s: &Screen) -> Vec<String> {
    let (cols, rows) = s.size();
    (0..rows)
        .map(|row| {
            let line: String = (0..cols).map(|col| s.cell(row, col).unwrap().ch).collect();
            line.trim_end().to_string()
        })
        .collect()
}

/// Five rows `a1`..`e5`, the cursor at the start of the third.
const LINES: &str = "a1\r\nb2\r\nc3\r\nd4\r\ne5\x1b[3;1H";

fn lines_then(bytes: &str) -> Vec<String> {
    let mut s = after(8, 5, LINES);
    put(&mut s, bytes);
    text(&s)
}

#[test]
fn text_wraps_at_the_last_column_only_when_more_text_comes() {
    let mut s = after(4, 3, "abcd");
    assert_eq!((s.cursor(), text(&s)[0].as_str()), ((0, 3), "abcd"));
    put(&mut s, "e");
    assert_eq!(
        (s.cursor(), text(&s)),
        ((1, 1), vec!["abcd".into(), "e".into(), "".into()])
    );
    // A line of the whole width and its newline take one row.
    let s = after(4, 3, "abcd\r\nx");
    assert_eq!(text(&s), ["abcd", "x", ""]);
    // An erase drops the wrap that waits.
    let s = after(4, 3, "abcd\x1b[Ke");
    assert_eq!(text(&s), ["abce", "", ""]);
    // Without autowrap the last column is written over.
    let s = after(4, 3, "\x1b[?7labcdef");
    assert_eq!(
        (s.cursor(), text(&s)),
        ((0, 3), vec!["abcf".into(), "".into(), "".into()])
    );
}

#[test]
fn the_controls_move_the_cursor() {
    let s = after(20, 3, "abc\x08X\ty\rZ");
    assert_eq!(text(&s)[0], "ZbX     y");
    let s = after(20, 3, "a\nb\x0bc\x0cd\x07\x7f");
    assert_eq!(text(&s), [" b", "  c", "   d"]);
    // The last tab stop is the last column.
    let s = after(10, 1, "\t\t\tx");
    assert_eq!(s.cursor(), (0, 9));
}

#[test]
fn the_cursor_sequences_move_and_stay_on_the_screen() {
    let at = |bytes: &str| after(10, 6, bytes).cursor();
    assert_eq!(at("\x1b[3;4H"), (2, 3));
    assert_eq!(at("\x1b[3;4f"), (2, 3));
    assert_eq!(at("\x1b[3;4H\x1b[H"), (0, 0));
    assert_eq!(at("\x1b[3;4H\x1b[A"), (1, 3));
    assert_eq!(at("\x1b[3;4H\x1b[2B"), (4, 3));
    assert_eq!(at("\x1b[3;4H\x1b[3C"), (2, 6));
    assert_eq!(at("\x1b[3;4H\x1b[2D"), (2, 1));
    assert_eq!(at("\x1b[3;4H\x1b[9G"), (2, 8));
    assert_eq!(at("\x1b[3;4H\x1b[5d"), (4, 3));
    assert_eq!(at("\x1b[3;4H\x1b[0A"), (1, 3));
}

#[test]
fn a_parameter_past_the_screen_stops_at_its_edge() {
    let at = |bytes: &str| after(10, 6, bytes).cursor();
    assert_eq!(at("\x1b[999;999H"), (5, 9));
    assert_eq!(at("\x1b[99999999999C\x1b[99999999999B"), (5, 9));
    assert_eq!(at("\x1b[999G\x1b[999d"), (5, 9));
    assert_eq!(at("\x1b[999D\x1b[999A"), (0, 0));
}

#[test]
fn erase_takes_the_part_it_names() {
    assert_eq!(lines_then("\x1b[2G\x1b[J"), ["a1", "b2", "c", "", ""]);
    assert_eq!(lines_then("\x1b[1J"), ["", "", " 3", "d4", "e5"]);
    assert_eq!(lines_then("\x1b[2J"), ["", "", "", "", ""]);
    assert_eq!(lines_then("\x1b[3J"), ["a1", "b2", "c3", "d4", "e5"]);
    assert_eq!(lines_then("\x1b[2G\x1b[K")[2], "c");
    assert_eq!(lines_then("\x1b[1K")[2], " 3");
    assert_eq!(lines_then("\x1b[2K"), ["a1", "b2", "", "d4", "e5"]);
    // The background in use stays on erased cells.
    let s = after(4, 2, "\x1b[41m\x1b[2J");
    assert_eq!(s.cell(1, 3).unwrap().bg, palette(1));
}

#[test]
fn characters_are_inserted_deleted_and_erased() {
    let row = |bytes: &str| {
        let mut s = after(8, 1, "abcdef\x1b[3G");
        put(&mut s, bytes);
        text(&s).remove(0)
    };
    assert_eq!(row("\x1b[2@"), "ab  cdef");
    assert_eq!(row("\x1b[2P"), "abef");
    assert_eq!(row("\x1b[2X"), "ab  ef");
    assert_eq!(row("\x1b[99@"), "ab");
    assert_eq!(row("\x1b[99P"), "ab");
    assert_eq!(row("\x1b[99X"), "ab");
}

#[test]
fn lines_are_inserted_and_deleted() {
    assert_eq!(lines_then("\x1b[L"), ["a1", "b2", "", "c3", "d4"]);
    assert_eq!(lines_then("\x1b[2M"), ["a1", "b2", "e5", "", ""]);
    assert_eq!(lines_then("\x1b[99M"), ["a1", "b2", "", "", ""]);
    // Outside the scroll region neither acts.
    assert_eq!(
        lines_then("\x1b[1;2r\x1b[3H\x1b[L\x1b[M"),
        ["a1", "b2", "c3", "d4", "e5"]
    );
}

#[test]
fn a_scroll_region_keeps_the_rows_outside_it() {
    assert_eq!(
        lines_then("\x1b[2;4r\x1b[4H\n"),
        ["a1", "c3", "d4", "", "e5"]
    );
    assert_eq!(
        lines_then("\x1b[2;4r\x1b[2H\x1bM"),
        ["a1", "", "b2", "c3", "e5"]
    );
    // `r` sends the cursor home; a region of one row is refused.
    assert_eq!(after(8, 5, "\x1b[3;3H\x1b[2;4r").cursor(), (0, 0));
    assert_eq!(after(8, 5, "\x1b[3;3H\x1b[4;4r").cursor(), (2, 2));
    // Without a region a line feed at the bottom and `ESC M` at the top move everything.
    assert_eq!(lines_then("\x1b[5H\n"), ["b2", "c3", "d4", "e5", ""]);
    assert_eq!(lines_then("\x1b[H\x1bM"), ["", "a1", "b2", "c3", "d4"]);
    // The cursor keys stop at the margins they start inside.
    let s = after(8, 5, "\x1b[2;4r\x1b[3H\x1b[9A");
    assert_eq!(s.cursor(), (1, 0));
    let s = after(8, 5, "\x1b[2;4r\x1b[3H\x1b[9B");
    assert_eq!(s.cursor(), (3, 0));
}

#[test]
fn the_cursor_and_the_colours_are_saved_and_restored() {
    for (save, restore) in [("\x1b7", "\x1b8"), ("\x1b[s", "\x1b[u")] {
        let mut s = after(8, 4, "\x1b[2;3H\x1b[31m");
        put(&mut s, save);
        put(&mut s, "\x1b[4;4H\x1b[0m");
        put(&mut s, restore);
        put(&mut s, "x");
        assert_eq!(s.cell(1, 2).unwrap().fg, palette(1), "{save:?}");
    }
}

#[test]
fn the_second_screen_leaves_the_first_one_and_its_cursor() {
    let mut s = after(8, 3, "shell$ \x1b[?1049h");
    assert_eq!(text(&s), ["", "", ""]);
    put(&mut s, "\x1b[3;5Hvi");
    assert_eq!(text(&s), ["", "", "    vi"]);
    put(&mut s, "\x1b[?1049l");
    assert_eq!((text(&s)[0].as_str(), s.cursor()), ("shell$", (0, 7)));
    // Leaving the screen one is not on does nothing.
    put(&mut s, "\x1b[3H\x1b[?1049l");
    assert_eq!(s.cursor(), (2, 0));
}

#[test]
fn reset_gives_a_new_screen() {
    let mut s = after(
        8,
        3,
        "ab\x1b[2;3r\x1b[31m\x1b[?25l\x1b[?7l\x1b[?1049hcd\x1bc",
    );
    assert_eq!(
        (text(&s), s.cursor(), s.cursor_shown()),
        (vec![String::new(); 3], (0, 0), true)
    );
    put(&mut s, "123456789");
    assert_eq!((s.cursor(), s.cell(0, 0).unwrap().fg), ((1, 1), FOREGROUND));
}

#[test]
fn the_question_of_the_cursor_is_answered() {
    let mut s = screen(200, 120);
    let mut answer = Vec::new();
    s.feed(b"\x1b[6n\x1b[105;42H\x1b[6n\x1b[5n", usize::MAX, &mut |a| {
        answer.extend_from_slice(a)
    });
    assert_eq!(answer, b"\x1b[1;1R\x1b[105;42R");
}

#[test]
fn the_colours_of_16_256_and_24_bits_are_taken() {
    let cell = |sgr: &str| after(4, 1, &format!("{sgr}x")).cell(0, 0).unwrap();
    assert_eq!(
        cell("\x1b[32;44m"),
        Cell {
            ch: 'x',
            fg: palette(2),
            bg: palette(4)
        }
    );
    assert_eq!(
        cell("\x1b[92;104m"),
        Cell {
            ch: 'x',
            fg: palette(10),
            bg: palette(12)
        }
    );
    assert_eq!(
        cell("\x1b[38;5;196;48;5;232m"),
        Cell {
            ch: 'x',
            fg: 0xff0000,
            bg: 0x080808
        }
    );
    assert_eq!(
        cell("\x1b[38;2;1;2;3;48;2;4;5;6m"),
        Cell {
            ch: 'x',
            fg: 0x010203,
            bg: 0x040506
        }
    );
    assert_eq!(
        cell("\x1b[31;41m\x1b[39;49m"),
        Cell {
            ch: 'x',
            fg: FOREGROUND,
            bg: BACKGROUND
        }
    );
    assert_eq!(cell("\x1b[31;41m\x1b[m"), cell(""));
    assert_eq!(cell("\x1b[1;31m").fg, palette(9));
    assert_eq!(cell("\x1b[1m\x1b[22;31m").fg, palette(1));
    assert_eq!(
        cell("\x1b[7m"),
        Cell {
            ch: 'x',
            fg: BACKGROUND,
            bg: FOREGROUND
        }
    );
    assert_eq!(cell("\x1b[7m\x1b[27m"), cell(""));
    assert_eq!(cell("\x1b[4m").fg, FOREGROUND | UNDERLINE);
    assert_eq!(cell("\x1b[4m\x1b[24m"), cell(""));
    // A colour cut short changes nothing.
    assert_eq!(cell("\x1b[38;2;1m"), cell(""));
    // Parameters past the sixteenth are dropped.
    assert_eq!(cell(&format!("\x1b[{}31m", "0;".repeat(20))), cell(""));
}

#[test]
fn utf8_gives_characters_and_broken_forms_give_the_replacement() {
    let row = |bytes: &[u8]| {
        let mut s = screen(12, 1);
        s.feed(bytes, usize::MAX, &mut |_| {});
        text(&s).remove(0)
    };
    assert_eq!(
        row("\u{e9}\u{2500}\u{20ac}\u{1f600}".as_bytes()),
        "\u{e9}\u{2500}\u{20ac}\u{1f600}"
    );
    assert_eq!(row(b"a\xffb\x80c"), "a\u{fffd}b\u{fffd}c");
    assert_eq!(row(b"\xc3x\xe2\x94y"), "\u{fffd}x\u{fffd}y");
    assert_eq!(row(b"\xed\xa0\x80z"), "\u{fffd}z");
    assert_eq!(row(b"\xc3\x1b[Cx"), "\u{fffd} x");
}

#[test]
fn an_overlong_form_is_refused() {
    let s = {
        let mut s = screen(4, 1);
        s.feed(b"\xc0\xafx", usize::MAX, &mut |_| {});
        s
    };
    assert_eq!(text(&s)[0], "\u{fffd}x");
}

#[test]
fn a_sequence_that_is_not_taken_leaves_no_trace() {
    for sequence in [
        "\x1b(B",
        "\x1b)0",
        "\x1b#8",
        "\x1b=",
        "\x1b>",
        "\x1bZ",
        "\x1b[>c",
        "\x1b[?1h",
        "\x1b[?2004l",
        "\x1b[!p",
        "\x1b[2 q",
        "\x1b[38:5:1m",
        "\x1b[1$r",
        "\x1b[5y",
        "\x1b[<0;1;1M",
        "\x1b]0;title\x07",
        "\x1b]2;title\x1b\\",
        "\x1bP1$r\x1b\\",
        "\x1b_hidden\x18",
        "\x1b[12\x18",
    ] {
        let mut s = after(12, 3, "ab\x1b[2;2H");
        put(&mut s, sequence);
        let state = (text(&s), s.cursor(), s.cell(0, 0));
        assert_eq!(
            state,
            (
                vec!["ab".into(), "".into(), "".into()],
                (1, 1),
                Some(Cell {
                    ch: 'a',
                    ..Cell::BLANK
                })
            ),
            "{sequence:?}"
        );
        put(&mut s, "z");
        assert_eq!(
            s.cell(1, 1),
            Some(Cell {
                ch: 'z',
                ..Cell::BLANK
            }),
            "{sequence:?}"
        );
    }
}

#[test]
fn a_control_inside_a_sequence_acts_and_the_sequence_goes_on() {
    let s = after(8, 3, "ab\x1b[\r\n2Cx");
    assert_eq!(
        (text(&s), s.cursor()),
        (vec!["ab".into(), "  x".into(), "".into()], (1, 3))
    );
}

#[test]
fn a_string_without_an_end_is_given_up() {
    let mut s = screen(8, 2);
    put(&mut s, "\x1b]0;");
    put(&mut s, &"t".repeat(4095));
    put(&mut s, "ok");
    assert_eq!(text(&s), ["tok", ""]);
}

/// A stream with every part of the parser in it.
const MIXED: &str = "head\r\n\x1b[31;1mred\x1b[0m \u{e9}\u{2500}\u{1f600}\x1b]0;t\x1b\\\x1b(B\
    \x1b[2;4r\x1b[4H\n\n\x1b[38;2;10;20;30mrgb\x1b7\x1b[?1049h\x1b[2Jalt\x1b[?1049l\x1b8\x1b[6n\
    \x1b[?25l\x1b[2@\x1b[P\x1b[L\x1bMend";

fn state(s: &Screen, reply: &[u8]) -> (Vec<Cell>, (usize, usize), bool, Vec<u8>) {
    let (cols, rows) = s.size();
    let cells = (0..rows)
        .flat_map(|r| (0..cols).map(move |c| (r, c)))
        .map(|(r, c)| s.cell(r, c).unwrap())
        .collect();
    (cells, s.cursor(), s.cursor_shown(), reply.to_vec())
}

#[test]
fn a_stream_cut_anywhere_gives_the_same_cells() {
    let bytes = MIXED.as_bytes();
    let run = |pieces: &mut dyn Iterator<Item = &[u8]>| {
        let mut s = screen(16, 6);
        let mut reply = Vec::new();
        for piece in pieces {
            s.feed(piece, usize::MAX, &mut |a| reply.extend_from_slice(a));
        }
        state(&s, &reply)
    };
    let whole = run(&mut [bytes].into_iter());
    for at in 0..=bytes.len() {
        let (a, b) = bytes.split_at(at);
        assert_eq!(run(&mut [a, b].into_iter()), whole, "cut at {at}");
    }
    assert_eq!(run(&mut bytes.chunks(1)), whole, "byte by byte");
}

/// A generator of the random tests (xorshift).
struct Random(u64);

impl Random {
    fn next(&mut self, below: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % below
    }

    /// Bytes rich in the pieces of sequences.
    fn stream(&mut self, len: usize) -> Vec<u8> {
        const PIECES: &[&str] = &[
            "\x1b[",
            "\x1b",
            "\x1b]",
            "?",
            ";",
            "1049",
            "25",
            "999999",
            "0",
            "3",
            "H",
            "J",
            "K",
            "L",
            "M",
            "P",
            "@",
            "X",
            "r",
            "m",
            "h",
            "l",
            "A",
            "B",
            "C",
            "D",
            "G",
            "d",
            "s",
            "u",
            "n",
            "6",
            "38;5;",
            "48;2;",
            "\n",
            "\r",
            "\t",
            "\x08",
            "\x1bM",
            "\x1bc",
            "\x1b7",
            "\x1b8",
            "word",
            "\u{e9}",
            "\u{2500}",
            "\u{1f600}",
            "\x07",
            "\x18",
        ];
        let mut out = Vec::new();
        while out.len() < len {
            if self.next(5) == 0 {
                out.push(self.next(256) as u8);
            } else {
                out.extend_from_slice(PIECES[self.next(PIECES.len() as u64) as usize].as_bytes());
            }
        }
        out
    }
}

#[test]
fn random_bytes_stay_on_the_screen() {
    let mut random = Random(0x5eed);
    for round in 0..3000 {
        let (cols, rows) = (1 + random.next(20) as usize, 1 + random.next(8) as usize);
        let mut s = screen(cols, rows);
        s.feed(&random.stream(400), usize::MAX, &mut |_| {});
        let (row, col) = s.cursor();
        assert!(
            row < rows && col < cols,
            "round {round}: cursor {row} {col}"
        );
    }
}

/// The byte a test puts where the library must not write.
const GUARD: u8 = 0x5a;

struct Picture {
    layout: Layout,
    buf: Vec<u8>,
}

impl Picture {
    fn new(width: u32, height: u32, stride: u32, format: Format) -> Picture {
        let layout = Layout::new(width, height, stride, format).unwrap();
        // Room past the end, which stays as it is.
        let buf = vec![GUARD; layout.size() + 64];
        Picture { layout, buf }
    }

    fn draw(&mut self, s: &mut Screen) {
        assert!(!s.draw(&self.layout, &mut self.buf, usize::MAX));
    }

    fn pixel(&self, x: usize, y: usize) -> u32 {
        let bytes = self.layout.format().bytes() as usize;
        let at = y * self.layout.stride() as usize + x * bytes;
        let mut pixel = [0; 4];
        pixel[..bytes].copy_from_slice(&self.buf[at..at + bytes]);
        u32::from_le_bytes(pixel)
    }

    /// The bytes past the rows and past the end of the buffer.
    fn outside_untouched(&self) -> bool {
        let row = (self.layout.width() * self.layout.format().bytes()) as usize;
        let stride = self.layout.stride() as usize;
        self.buf[..self.layout.size()]
            .chunks(stride)
            .all(|line| line[row..].iter().all(|&b| b == GUARD))
            && self.buf[self.layout.size()..].iter().all(|&b| b == GUARD)
    }

    fn crc(&self) -> u32 {
        !self.buf.iter().fold(!0u32, |crc, &byte| {
            (0..8).fold(crc ^ u32::from(byte), |c, _| {
                c >> 1 ^ (0xedb8_8320 & (c & 1).wrapping_neg())
            })
        })
    }
}

/// Every pixel of the cell at `row`, `col` is the glyph of `ch` in the two colours.
fn assert_cell(p: &Picture, row: usize, col: usize, ch: char, fg: u32, bg: u32) {
    let font = p.layout.font();
    let glyph = font.glyph(ch).unwrap();
    for (y, bits) in glyph.iter().enumerate() {
        for x in 0..font.width {
            let lit = bits & (0x8000 >> x) != 0;
            let want = p.layout.format().pixel(if lit { fg } else { bg });
            let got = p.pixel(col * font.width + x, row * font.height + y);
            assert_eq!(got, want, "{ch:?} at {x} {y}");
        }
    }
}

#[test]
fn glyphs_are_drawn_in_16_and_32_bits_with_any_stride() {
    for (width, height, stride, format) in [
        (64, 64, 128, Format::R5g6b5),
        (80, 70, 200, Format::R5g6b5),
        (64, 64, 256, Format::X8r8g8b8),
        (100, 100, 416, Format::A8b8g8r8),
        (1600, 72, 6400, Format::A8r8g8b8),
        (1700, 100, 3404, Format::R5g6b5),
    ] {
        let mut p = Picture::new(width, height, stride, format);
        let (cols, rows) = p.layout.grid();
        let mut s = screen(cols, rows);
        put(
            &mut s,
            "\x1b[?25l\x1b[38;2;200;100;50;48;2;10;20;30mQ\x1b[2;3Hg",
        );
        p.draw(&mut s);
        assert_cell(&p, 0, 0, 'Q', 0xc86432, 0x0a141e);
        assert_cell(&p, 1, 2, 'g', 0xc86432, 0x0a141e);
        assert_cell(&p, 0, 1, ' ', FOREGROUND, BACKGROUND);
        assert!(p.outside_untouched(), "{width}x{height} {format:?}");
        // Every pixel of the screen is written, the margins too.
        let black = format.pixel(BACKGROUND);
        for y in 0..height as usize {
            assert_eq!(p.pixel(width as usize - 1, y), black, "row {y}");
        }
        for x in 0..width as usize {
            assert_eq!(p.pixel(x, height as usize - 1), black, "column {x}");
        }
    }
}

#[test]
fn the_pixels_of_each_format_have_their_order_and_an_opaque_top_byte() {
    let rgb = 0x00ff_8008;
    assert_eq!(Format::R5g6b5.pixel(rgb), 0xfc01);
    assert_eq!(Format::X8r8g8b8.pixel(rgb), 0xffff_8008);
    assert_eq!(Format::A8r8g8b8.pixel(rgb), 0xffff_8008);
    assert_eq!(Format::X8b8g8r8.pixel(rgb), 0xff08_80ff);
    assert_eq!(Format::A8b8g8r8.pixel(rgb), 0xff08_80ff);
    for name in ["r5g6b5", "x8r8g8b8", "a8r8g8b8", "x8b8g8r8", "a8b8g8r8"] {
        assert!(Format::from_name(name.as_bytes()).is_some(), "{name}");
    }
    assert_eq!(Format::from_name(b"r8g8b8"), None);
}

#[test]
fn the_font_has_the_characters_of_a_console() {
    for font in [&SMALL, &LARGE] {
        for c in (' '..='~').chain([
            '\u{e9}', '\u{410}', '\u{44f}', '\u{2500}', '\u{2588}', '\u{fffd}',
        ]) {
            // The replacement character has no glyph and is drawn as the frame.
            assert_eq!(font.glyph(c).is_some(), c != '\u{fffd}', "{c:?}");
        }
    }
}

#[test]
fn a_character_without_a_glyph_is_a_frame() {
    let mut p = Picture::new(64, 64, 256, Format::X8r8g8b8);
    let mut s = screen(8, 4);
    put(&mut s, "\x1b[?25l\u{4e00}\u{1f600}");
    p.draw(&mut s);
    let lit = |x, y| p.pixel(x, y) == Format::X8r8g8b8.pixel(FOREGROUND);
    for col in [0, 8] {
        for y in 0..16 {
            for x in 0..8 {
                let edge = ((y == 1 || y == 14) && (1..=6).contains(&x))
                    || ((2..14).contains(&y) && (x == 1 || x == 6));
                assert_eq!(lit(col + x, y), edge, "{x} {y}");
            }
        }
    }
}

#[test]
fn the_cursor_and_underline_are_drawn() {
    let mut p = Picture::new(64, 64, 128, Format::R5g6b5);
    let mut s = screen(8, 4);
    put(&mut s, "\x1b[4mu\x1b[0mv\x08");
    p.draw(&mut s);
    // The cursor stands on `v`.
    assert_cell(&p, 0, 1, 'v', BACKGROUND, FOREGROUND);
    for x in 0..8 {
        assert_eq!(p.pixel(x, 14), Format::R5g6b5.pixel(FOREGROUND));
    }
    put(&mut s, "\x1b[4;8H");
    p.draw(&mut s);
    assert_cell(&p, 0, 1, 'v', FOREGROUND, BACKGROUND);
    assert_cell(&p, 3, 7, ' ', BACKGROUND, FOREGROUND);
    put(&mut s, "\x1b[?25l");
    p.draw(&mut s);
    assert_cell(&p, 3, 7, ' ', FOREGROUND, BACKGROUND);
}

/// A scene with colours, a box, a scroll and a cursor, drawn at 320x200.
fn scene(format: Format) -> u32 {
    let mut p = Picture::new(320, 200, 320 * format.bytes() + 16, format);
    let (cols, rows) = p.layout.grid();
    let mut s = screen(cols, rows);
    for i in 0..30 {
        put(
            &mut s,
            &format!(
                "\r\n\x1b[{}mline {i} \x1b[1;4m\u{2502}bold\x1b[0m",
                31 + i % 7
            ),
        );
    }
    put(
        &mut s,
        "\x1b[2;5H\x1b[48;5;24m \u{250c}\u{2500}\u{2510} \u{4e00} ",
    );
    p.draw(&mut s);
    p.crc()
}

/// Pins the picture: a change of these numbers is a change of what a user sees.
#[test]
fn the_picture_of_a_scene_is_the_pinned_one() {
    assert_eq!(scene(Format::R5g6b5), 0xf127_652a);
    assert_eq!(scene(Format::X8r8g8b8), 0xd774_ea3c);
}

#[test]
fn only_cells_that_differ_from_the_pixels_are_written() {
    let mut p = Picture::new(64, 64, 256, Format::X8r8g8b8);
    let mut s = screen(8, 4);
    put(&mut s, "\x1b[?25labc\r\nabc");
    p.draw(&mut s);
    p.buf.fill(GUARD);
    // The same text again, and one new character.
    put(&mut s, "\x1b[Habc\r\nabZ");
    p.draw(&mut s);
    for y in 0..64 {
        for x in 0..64 {
            let in_z = (16..24).contains(&x) && (16..32).contains(&y);
            assert_eq!(
                p.pixel(x, y) != u32::from_le_bytes([GUARD; 4]),
                in_z,
                "{x} {y}"
            );
        }
    }
    // After `invalidate` everything is written.
    s.invalidate();
    p.draw(&mut s);
    assert!(
        p.buf[..p.layout.size()]
            .chunks(4)
            .all(|pixel| pixel != [GUARD; 4])
    );
}

#[test]
fn a_step_writes_about_its_budget_and_the_steps_finish() {
    let mut p = Picture::new(160, 128, 640, Format::X8r8g8b8);
    let mut s = screen(20, 8);
    put(&mut s, "\x1b[?25l");
    put(&mut s, &"x".repeat(160));
    let cell = 8 * 16 * 4;
    let mut before = p.buf.clone();
    let mut steps = 0;
    loop {
        let more = s.draw(&p.layout, &mut p.buf, 4 * cell);
        let written = before.iter().zip(&p.buf).filter(|(a, b)| a != b).count();
        assert!(written <= 4 * cell, "step {steps} wrote {written} bytes");
        before.copy_from_slice(&p.buf);
        steps += 1;
        if !more {
            break;
        }
        assert!(steps < 100);
    }
    assert_eq!(steps, 40);
    assert_cell(&p, 7, 19, 'x', FOREGROUND, BACKGROUND);
}

#[test]
fn rows_that_change_all_the_time_leave_the_others_their_turn() {
    let mut p = Picture::new(160, 128, 640, Format::X8r8g8b8);
    let mut s = screen(20, 8);
    put(&mut s, "\x1b[?25l\x1b[8Hlast");
    for i in 0..60 {
        // The first row changes whole before every step.
        put(&mut s, "\x1b[H");
        put(&mut s, &(if i % 2 == 0 { "a" } else { "b" }).repeat(20));
        s.draw(&p.layout, &mut p.buf, 4 * 8 * 16 * 4);
    }
    assert_cell(&p, 7, 0, 'l', FOREGROUND, BACKGROUND);
}

#[test]
fn a_pass_ends_while_every_row_changes_before_every_step() {
    let mut p = Picture::new(160, 128, 640, Format::X8r8g8b8);
    let mut s = screen(20, 8);
    put(&mut s, "\x1b[?25l");
    let mut steps = 0;
    loop {
        put(&mut s, "\x1b[H");
        put(
            &mut s,
            &(if steps % 2 == 0 { "a" } else { "b" }).repeat(160),
        );
        if !s.draw(&p.layout, &mut p.buf, 20 * 8 * 16 * 4) {
            break;
        }
        steps += 1;
        assert!(steps < 20, "the pass does not end");
    }
}

#[test]
fn drawing_in_steps_gives_the_picture_of_one_full_drawing() {
    let mut random = Random(0xfeed);
    for round in 0..150 {
        let format = [Format::R5g6b5, Format::X8r8g8b8][round % 2];
        let mut steps = Picture::new(96, 80, 96 * format.bytes() + 8, format);
        let (cols, rows) = steps.layout.grid();
        let mut s = screen(cols, rows);
        let mut stream = Vec::new();
        for _ in 0..8 {
            let piece = random.stream(120);
            s.feed(&piece, usize::MAX, &mut |_| {});
            stream.extend(piece);
            s.draw(&steps.layout, &mut steps.buf, random.next(2000) as usize);
        }
        // The pass in progress, then one for what changed behind it.
        for _ in 0..2 {
            while s.draw(&steps.layout, &mut steps.buf, 700) {}
        }
        let mut full = Picture::new(96, 80, 96 * format.bytes() + 8, format);
        let mut fresh = screen(cols, rows);
        fresh.feed(&stream, usize::MAX, &mut |_| {});
        full.draw(&mut fresh);
        assert!(steps.buf == full.buf, "round {round}");
        assert!(steps.outside_untouched(), "round {round}");
    }
}

#[test]
fn shapes_that_do_not_fit_are_refused() {
    let layout = |w, h, stride| Layout::new(w, h, stride, Format::X8r8g8b8);
    assert!(layout(64, 64, 256).is_some());
    assert!(layout(4096, 4096, 16384).is_some());
    assert_eq!(layout(63, 64, 256), None);
    assert_eq!(layout(64, 63, 256), None);
    assert_eq!(layout(4097, 64, 16388), None);
    assert_eq!(layout(64, 4097, 256), None);
    assert_eq!(layout(64, 64, 258), None);
    assert_eq!(
        layout(64, 4096, 1 << 20),
        None,
        "the size does not fit in u32"
    );
    assert_eq!(layout(u32::MAX, 64, 256), None);
}

#[test]
fn a_stride_shorter_than_a_row_is_refused() {
    assert_eq!(Layout::new(64, 64, 252, Format::X8r8g8b8), None);
    assert_eq!(Layout::new(1984, 64, 3840, Format::R5g6b5), None);
}

#[test]
fn a_short_buffer_and_a_wrong_grid_write_nothing_outside() {
    let mut p = Picture::new(64, 64, 256, Format::X8r8g8b8);
    let mut s = screen(40, 20);
    put(&mut s, &"w".repeat(800));
    let size = p.layout.size();
    assert!(!s.draw(&p.layout, &mut p.buf[..size - 1], usize::MAX));
    assert!(p.buf.iter().all(|&b| b == GUARD));
    // A grid larger than the buffer: the cells inside it are drawn.
    p.draw(&mut s);
    assert!(p.outside_untouched());
    assert_cell(&p, 0, 0, 'w', FOREGROUND, BACKGROUND);
}

#[test]
fn sizes_and_memory_of_a_screen_are_checked() {
    let cells = vec![Cell::BLANK; Screen::cells_needed(8, 4)].leak();
    assert!(Screen::new(8, 5, cells).is_none());
    for (cols, rows) in [(0, 1), (1, 0), (513, 1), (1, 257), (usize::MAX, usize::MAX)] {
        let cells = vec![Cell::BLANK; 2048].leak();
        assert!(Screen::new(cols, rows, cells).is_none(), "{cols}x{rows}");
    }
}

/// Feeds the recorded bytes of a program of BusyBox and compares the screen and the cursor with
/// what tmux showed at each checkpoint (recordings/record.sh).
fn replay(name: &str, bytes: &[u8], screens: &str) {
    let mut s = screen(60, 15);
    let mut fed = 0;
    let mut checkpoints = 0;
    let mut lines = screens.lines();
    while let Some(head) = lines.next() {
        let mut numbers = head
            .strip_prefix("== ")
            .unwrap()
            .split(' ')
            .map(|n| n.parse::<usize>().unwrap());
        let [at, row, col] = std::array::from_fn(|_| numbers.next().unwrap());
        s.feed(&bytes[fed..at], usize::MAX, &mut |_| {});
        fed = at;
        let want: Vec<String> = lines.by_ref().take(15).map(str::to_string).collect();
        assert_eq!(text(&s), want, "{name} at byte {at}");
        assert_eq!(s.cursor(), (row, col), "{name} at byte {at}");
        checkpoints += 1;
    }
    assert!(checkpoints > 0 && fed == bytes.len(), "{name}");
}

macro_rules! recorded {
    ($test:ident, $name:literal) => {
        #[test]
        fn $test() {
            replay(
                $name,
                include_bytes!(concat!("../recordings/", $name, ".bin")),
                include_str!(concat!("../recordings/", $name, ".screens")),
            );
        }
    };
}

recorded!(a_recorded_session_of_vi_gives_its_screens, "vi");
recorded!(a_recorded_session_of_less_gives_its_screens, "less");
recorded!(a_recorded_session_of_top_gives_its_screens, "top");

#[test]
fn a_cursor_whose_pixels_were_there_already_leaves_no_trail() {
    let pieces = [
        "\x1b[2;1H\x1b[7m \x1b[0m\x1b[4;1H",
        "\x1b[2;1H \x1b[2;1H",
        "\x1b[4;1H",
    ];
    let mut p = Picture::new(64, 64, 256, Format::X8r8g8b8);
    let mut s = screen(8, 4);
    for piece in pieces {
        put(&mut s, piece);
        p.draw(&mut s);
    }
    let mut full = Picture::new(64, 64, 256, Format::X8r8g8b8);
    full.draw(&mut after(8, 4, &pieces.concat()));
    assert!(p.buf == full.buf, "a cursor stayed on the screen");
}

#[test]
fn a_string_of_escapes_of_any_length_is_taken() {
    let mut s = screen(8, 2);
    put(&mut s, "\x1b]");
    s.feed(&[0x1b; 70_000], usize::MAX, &mut |_| {});
    put(&mut s, "\\ok");
    assert_eq!(text(&s), ["ok", ""]);
}

#[test]
fn feed_stops_at_its_bound_of_cells_and_goes_on_from_there() {
    let mut bytes = b"some text\r\n".to_vec();
    bytes.extend("\x1bc\x1b[2Jx\x1b[6n".repeat(100).bytes());
    let (cols, rows) = (40, 10);
    let mut whole = screen(cols, rows);
    let mut reply = Vec::new();
    assert_eq!(
        whole.feed(&bytes, usize::MAX, &mut |a| reply.extend_from_slice(a)),
        bytes.len()
    );
    let mut s = screen(cols, rows);
    let mut pieces = Vec::new();
    let (mut at, mut calls) = (0, 0);
    while at < bytes.len() {
        let taken = s.feed(&bytes[at..], 1000, &mut |a| pieces.extend_from_slice(a));
        // One `ESC c` (800 cells) may pass the bound: two of them never go in one call.
        let resets = bytes[at..at + taken]
            .windows(2)
            .filter(|w| w == b"\x1bc")
            .count();
        assert!(taken > 0 && resets <= 1, "{resets} resets in one call");
        at += taken;
        calls += 1;
    }
    assert!(calls >= 50, "{calls} calls");
    assert_eq!(state(&s, &pieces), state(&whole, &reply));
}

#[test]
fn what_init_tells_of_a_buffer_reads_back() {
    use crate::handoff::{Handoff, Refusal};
    let layout = Layout::new(1920, 1080, 7936, Format::A8b8g8r8).unwrap();
    for told in [
        Handoff::Buffer {
            base: 0x3f40_0000,
            layout,
        },
        Handoff::None(Refusal::Tree),
        Handoff::None(Refusal::InDevice),
    ] {
        assert_eq!(Handoff::from_bytes(&told.to_bytes()), Some(told));
    }
    let mut bytes = Handoff::None(Refusal::Tree).to_bytes();
    bytes[21] = 12;
    assert_eq!(Handoff::from_bytes(&bytes), None);
    assert_eq!(Handoff::from_bytes(&[0; 24]), None);
    assert_eq!(Handoff::from_bytes(&[0; 23]), None);
}

#[test]
fn a_program_sets_and_ends_the_application_cursor_keys() {
    let mut s = screen(8, 4);
    assert!(!s.application_cursor());
    put(&mut s, "\x1b[?1;25h");
    assert!(s.application_cursor(), "set");
    put(&mut s, "\x1b[?1l");
    assert!(!s.application_cursor(), "ended");
    put(&mut s, "\x1b[?1h\x1bc");
    assert!(!s.application_cursor(), "a reset ends it");
}
