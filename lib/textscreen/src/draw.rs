// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Cells into pixels. The buffer is written in whole rows of a glyph and never read.

use crate::cell::{BACKGROUND, Cell, UNDERLINE};
use crate::font::{Font, MAX_WIDTH};
use crate::screen::{MAX_COLS, MAX_ROWS, Screen};

/// The least side of a buffer in pixels.
pub const MIN_SIDE: u32 = 64;
/// The most side of a buffer in pixels.
pub const MAX_SIDE: u32 = 4096;

/// The pixel formats of `simple-framebuffer` the console draws.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    R5g6b5,
    X8r8g8b8,
    A8r8g8b8,
    X8b8g8r8,
    A8b8g8r8,
}

impl Format {
    /// The format of its name in the device tree.
    pub fn from_name(name: &[u8]) -> Option<Format> {
        Some(match name {
            b"r5g6b5" => Format::R5g6b5,
            b"x8r8g8b8" => Format::X8r8g8b8,
            b"a8r8g8b8" => Format::A8r8g8b8,
            b"x8b8g8r8" => Format::X8b8g8r8,
            b"a8b8g8r8" => Format::A8b8g8r8,
            _ => return None,
        })
    }

    /// The name of the format in the device tree.
    pub fn name(self) -> &'static str {
        match self {
            Format::R5g6b5 => "r5g6b5",
            Format::X8r8g8b8 => "x8r8g8b8",
            Format::A8r8g8b8 => "a8r8g8b8",
            Format::X8b8g8r8 => "x8b8g8r8",
            Format::A8b8g8r8 => "a8b8g8r8",
        }
    }

    /// The bytes of one pixel.
    pub fn bytes(self) -> u32 {
        match self {
            Format::R5g6b5 => 2,
            _ => 4,
        }
    }

    /// The pixel of the colour 0x00RRGGBB.
    pub fn pixel(self, rgb: u32) -> u32 {
        let [_, r, g, b] = rgb.to_be_bytes().map(u32::from);
        // The top byte is opaque in the formats with alpha, and the others ignore it.
        let top = if cfg!(feature = "break-text-alpha") {
            0
        } else {
            0xff00_0000
        };
        match self {
            Format::R5g6b5 => (r >> 3) << 11 | (g >> 2) << 5 | b >> 3,
            Format::X8r8g8b8 | Format::A8r8g8b8 => top | r << 16 | g << 8 | b,
            Format::X8b8g8r8 | Format::A8b8g8r8 => top | b << 16 | g << 8 | r,
        }
    }
}

/// The shape of a buffer of pixels, checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    width: u32,
    height: u32,
    stride: u32,
    format: Format,
}

impl Layout {
    /// `None` when a side lies outside `MIN_SIDE..=MAX_SIDE`, the stride is shorter than a
    /// row or no whole number of pixels, or the size does not fit in `u32`.
    pub fn new(width: u32, height: u32, stride: u32, format: Format) -> Option<Layout> {
        let sides = MIN_SIDE..=MAX_SIDE;
        let short =
            stride < width.checked_mul(format.bytes())? && !cfg!(feature = "break-text-stride");
        if !sides.contains(&width)
            || !sides.contains(&height)
            || short
            || !stride.is_multiple_of(format.bytes())
        {
            return None;
        }
        stride.checked_mul(height)?;
        Some(Layout {
            width,
            height,
            stride,
            format,
        })
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn stride(&self) -> u32 {
        self.stride
    }

    pub fn format(&self) -> Format {
        self.format
    }

    /// The bytes of the buffer.
    pub fn size(&self) -> usize {
        self.stride as usize * self.height as usize
    }

    /// The font of this buffer.
    pub fn font(&self) -> &'static Font {
        Font::for_width(self.width)
    }

    /// The columns and rows of text the buffer holds.
    pub fn grid(&self) -> (usize, usize) {
        let font = self.font();
        (
            (self.width as usize / font.width).min(MAX_COLS),
            (self.height as usize / font.height).min(MAX_ROWS),
        )
    }

    /// Fills `width` by `height` pixels at `x`, `y`, a rectangle inside the buffer.
    fn fill(&self, buf: &mut [u8], x: usize, y: usize, width: usize, height: usize, rgb: u32) {
        let bytes = self.format.bytes() as usize;
        let pixel = self.format.pixel(rgb).to_le_bytes();
        for line in y..y + height {
            let at = line * self.stride as usize + x * bytes;
            for place in buf[at..at + width * bytes].chunks_exact_mut(bytes) {
                place.copy_from_slice(&pixel[..bytes]);
            }
        }
    }

    /// Draws `cell` at the column and row of a grid of `font`, a place inside the buffer.
    fn cell(&self, buf: &mut [u8], font: &Font, col: usize, row: usize, cell: Cell) {
        // The size of a pixel is a constant of each copy, which spares a call for every pixel.
        match self.format {
            Format::R5g6b5 => self.glyph::<2>(buf, font, col, row, cell),
            _ => self.glyph::<4>(buf, font, col, row, cell),
        }
    }

    fn glyph<const BYTES: usize>(
        &self,
        buf: &mut [u8],
        font: &Font,
        col: usize,
        row: usize,
        cell: Cell,
    ) {
        let pixel = |rgb| {
            let mut pixel = [0; BYTES];
            pixel.copy_from_slice(&self.format.pixel(rgb).to_le_bytes()[..BYTES]);
            pixel
        };
        let pixels = [pixel(cell.bg), pixel(cell.fg & !UNDERLINE)];
        let width = font.width * BYTES;
        let mut line = [0u8; MAX_WIDTH * 4];
        let mut at = row * font.height * self.stride as usize + col * width;
        let glyph = font.glyph(cell.ch);
        for y in 0..font.height {
            let mut bits = glyph.map_or_else(|| font.frame(y), |g| g[y]);
            if cell.fg & UNDERLINE != 0 && y == font.height - 2 {
                bits = 0xffff;
            }
            for (x, place) in line[..width]
                .as_chunks_mut::<BYTES>()
                .0
                .iter_mut()
                .enumerate()
            {
                *place = pixels[usize::from(bits >> (15 - x) & 1)];
            }
            buf[at..at + width].copy_from_slice(&line[..width]);
            at += self.stride as usize;
        }
    }
}

impl Screen<'_> {
    /// Draws cells that differ from the pixels, until about `budget` bytes are written (one
    /// cell at least, and the margins of a new buffer whole). Returns true while cells are
    /// left. A buffer shorter than `layout.size()` is left alone and gives false. Cells that
    /// lie outside the buffer are not drawn. The budget counts bytes written: comparing cells
    /// that need no drawing is outside it.
    pub fn draw(&mut self, layout: &Layout, buf: &mut [u8], budget: usize) -> bool {
        let Some(buf) = buf.get_mut(..layout.size()) else {
            return false;
        };
        let font = layout.font();
        let (cols, rows) = self.size();
        let (cols, rows) = (
            cols.min(layout.width as usize / font.width),
            rows.min(layout.height as usize / font.height),
        );
        let cell_bytes = font.width * font.height * layout.format.bytes() as usize;
        let mut written = 0;
        if self.margins {
            let (w, h) = (layout.width as usize, layout.height as usize);
            let (grid_w, grid_h) = (cols * font.width, rows * font.height);
            layout.fill(buf, grid_w, 0, w - grid_w, grid_h, BACKGROUND);
            layout.fill(buf, 0, grid_h, w, h - grid_h, BACKGROUND);
            self.margins = false;
        }
        // The row the cursor left and the row it is on.
        for row in [self.cursor_drawn, self.row] {
            if let Some(dirty) = self.dirty.get_mut(row) {
                *dirty = true;
            }
        }
        let (first_row, first_col) = self.next;
        for turn in 0..rows {
            let row = (first_row + turn) % rows;
            if !self.dirty[row] {
                continue;
            }
            // The first row of a step starts where the last one stopped. The position only
            // goes forward, so a row that changes all the time leaves the others their turn.
            let from = if turn == 0 && row == first_row {
                first_col
            } else {
                0
            };
            for col in from..cols {
                let cell = self.look(row, col);
                let under_cursor = self.cursor_shown && (row, col) == (self.row, self.col);
                if *self.shown(row, col) == cell && !cfg!(feature = "break-text-shown") {
                    // Pixels that already are the cursor's: its row is this one.
                    if under_cursor && !cfg!(feature = "break-text-cursor-trail") {
                        self.cursor_drawn = row;
                    }
                    continue;
                }
                if written >= budget && written > 0 && !cfg!(feature = "break-text-budget") {
                    self.next = (row, col);
                    return true;
                }
                layout.cell(buf, font, col, row, cell);
                *self.shown(row, col) = cell;
                if under_cursor {
                    self.cursor_drawn = row;
                }
                written += cell_bytes;
            }
            // The cells before the start wait for the next turn of this row.
            self.dirty[row] = (0..from.min(cols)).any(|col| {
                let cell = self.look(row, col);
                *self.shown(row, col) != cell
            });
        }
        self.next = (0, 0);
        self.dirty[..rows].contains(&true)
    }

    /// What the pixels of a cell are to show: the cell, inverted under the cursor.
    fn look(&self, row: usize, col: usize) -> Cell {
        let cell = self.cell(row, col).unwrap_or(Cell::BLANK);
        if self.cursor_shown && (row, col) == (self.row, self.col) {
            cell.inverted()
        } else {
            cell
        }
    }
}
