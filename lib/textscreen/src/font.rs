// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Spleen 2.3.0 in two sizes (third-party/spleen, BSD-2-Clause).

include!(concat!(env!("OUT_DIR"), "/glyphs.rs"));

/// The widest and tallest cell of the two fonts.
pub const MAX_WIDTH: usize = 12;

/// The screen width in pixels from which the large font is taken.
pub const LARGE_FROM: u32 = 1600;

/// One size of the font.
pub struct Font {
    /// The width of a cell in pixels.
    pub width: usize,
    /// The height of a cell in pixels.
    pub height: usize,
    codes: &'static [u16],
    rows: &'static [u16],
}

/// The 8x16 size.
pub static SMALL: Font = Font {
    width: 8,
    height: 16,
    codes: &SMALL_CODES,
    rows: &SMALL_ROWS,
};

/// The 12x24 size.
pub static LARGE: Font = Font {
    width: 12,
    height: 24,
    codes: &LARGE_CODES,
    rows: &LARGE_ROWS,
};

impl Font {
    /// The font of a screen `width` pixels wide.
    pub fn for_width(width: u32) -> &'static Font {
        if width >= LARGE_FROM { &LARGE } else { &SMALL }
    }

    /// The rows of the glyph of `c`, the leftmost pixel in bit 15; `None` for a character the
    /// font has no glyph of.
    pub fn glyph(&self, c: char) -> Option<&[u16]> {
        let code = u16::try_from(u32::from(c)).ok()?;
        let i = self.codes.binary_search(&code).ok()?;
        Some(&self.rows[i * self.height..][..self.height])
    }

    /// The row `y` of the frame drawn for a character without a glyph: one pixel wide, one
    /// pixel inside the cell.
    pub(crate) fn frame(&self, y: usize) -> u16 {
        let inner = (0xffffu16 << (16 - (self.width - 2))) >> 1;
        if y == 1 || y == self.height - 2 {
            inner
        } else if y > 1 && y < self.height - 2 {
            0x4000 | (0x8000 >> (self.width - 2))
        } else {
            0
        }
    }
}
