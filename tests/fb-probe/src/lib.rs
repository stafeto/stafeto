// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The test picture of the probe of the frame buffer (stafeto#1620, step 1): eight bars of
//! colour, a white frame of one pixel on the edge of the buffer and a few lines of text with the
//! sizes. The program draws it on the board and xtask draws it on the host to compare the
//! screenshot of QEMU with it.

#![no_std]

use core::fmt::Write;
use textscreen::{Cell, Layout, Screen};

/// The colours of the bars from the left, as `0x00RRGGBB`: their order shows a swap of red and
/// blue on a screen.
pub const BARS: [u32; 8] = [
    0x00ff_ffff,
    0x00ff_ff00,
    0x0000_ffff,
    0x0000_ff00,
    0x00ff_00ff,
    0x00ff_0000,
    0x0000_00ff,
    0x0000_0000,
];

const WHITE: u32 = 0x00ff_ffff;

/// The rows of the band of text and the most columns of it.
const ROWS: usize = 4;
const COLS: usize = 80;

/// The cells `paint` wants.
pub const CELLS: usize = Screen::cells_needed(COLS, ROWS);

/// Writes the pixels of `rgb` over the columns `from..to` of the lines `lines`.
fn fill(
    layout: &Layout,
    buf: &mut [u8],
    from: u32,
    to: u32,
    lines: core::ops::Range<u32>,
    rgb: u32,
) {
    let bytes = layout.format().bytes() as usize;
    let pixel = layout.format().pixel(rgb).to_le_bytes();
    for y in lines {
        let start = y as usize * layout.stride() as usize + from as usize * bytes;
        let Some(line) = buf.get_mut(start..start + (to - from) as usize * bytes) else {
            return;
        };
        for out in line.chunks_exact_mut(bytes) {
            out.copy_from_slice(&pixel[..bytes]);
        }
    }
}

/// Fills the whole picture with one colour.
pub fn clear(layout: &Layout, buf: &mut [u8], lines: u32, rgb: u32) {
    let lines = 0..lines.min(layout.height());
    fill(layout, buf, 0, layout.width(), lines, rgb);
}

/// Draws the test picture into `buf`, `layout.size()` bytes. False when `buf` or `cells` is too
/// small or the picture has no room for the band of text.
pub fn paint(layout: &Layout, buf: &mut [u8], cells: &mut [Cell]) -> bool {
    if buf.len() < layout.size() {
        return false;
    }
    let (width, height) = (layout.width(), layout.height());
    for (i, &rgb) in BARS.iter().enumerate() {
        let i = i as u32;
        fill(
            layout,
            buf,
            width * i / 8,
            width * (i + 1) / 8,
            0..height,
            rgb,
        );
    }
    // The text is a screen of its own over a band of lines in the middle.
    let font = layout.font();
    let band = (ROWS * font.height) as u32;
    let top = height.saturating_sub(band) / 2;
    let Some(inner) = Layout::new(width, band.min(height), layout.stride(), layout.format()) else {
        return false;
    };
    let cols = (width as usize / font.width).min(COLS);
    let Some(mut screen) = Screen::new(cols, ROWS, cells) else {
        return false;
    };
    let mut text = Text {
        screen: &mut screen,
    };
    let _ = write!(
        text,
        "\x1b[?25l\r\n stafeto fb-probe {width}x{height} stride {} {}\r\n {}x{} cells of {}x{}",
        layout.stride(),
        layout.format().name(),
        width as usize / font.width,
        height as usize / font.height,
        font.width,
        font.height,
    );
    let at = top as usize * layout.stride() as usize;
    let Some(part) = buf.get_mut(at..) else {
        return false;
    };
    screen.draw(&inner, part, usize::MAX);
    // The frame last: the band covers the sides.
    fill(layout, buf, 0, width, 0..1, WHITE);
    fill(layout, buf, 0, width, height - 1..height, WHITE);
    fill(layout, buf, 0, 1, 0..height, WHITE);
    fill(layout, buf, width - 1, width, 0..height, WHITE);
    true
}

/// The points `samples` gives.
pub const SAMPLES: usize = 64;

/// Points of the picture whose colour is known, each as (column, line, `0x00RRGGBB`): six in
/// each bar, above and below the band of text, and sixteen on the frame. The program reads them
/// back on the board.
pub fn samples(layout: &Layout) -> [(u32, u32, u32); SAMPLES] {
    let (width, height) = (layout.width(), layout.height());
    let mut out = [(0, 0, WHITE); SAMPLES];
    let mut at = 0;
    let mut put = |point| {
        out[at] = point;
        at += 1;
    };
    for (i, &rgb) in BARS.iter().enumerate() {
        let x = width * i as u32 / 8 + width / 16;
        for sixteenth in [1, 2, 3, 13, 14, 15] {
            put((x, height * sixteenth / 16, rgb));
        }
    }
    for k in 1..5 {
        let (x, y) = (width * k / 5, height * k / 5);
        put((x, 0, WHITE));
        put((x, height - 1, WHITE));
        put((0, y, WHITE));
        put((width - 1, y, WHITE));
    }
    out
}

/// The stream of a screen as `Write`.
struct Text<'a, 's> {
    screen: &'a mut Screen<'s>,
}

impl Write for Text<'_, '_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let mut rest = s.as_bytes();
        while !rest.is_empty() {
            let taken = self.screen.feed(rest, usize::MAX, &mut |_| {});
            rest = &rest[taken..];
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
