// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A cell of the grid and its colours.

/// The default foreground, 0x00RRGGBB.
pub const FOREGROUND: u32 = 0x00e5_e5e5;
/// The default background.
pub const BACKGROUND: u32 = 0x0000_0000;

/// The colour of a cell as a program names it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Color {
    #[default]
    Default,
    /// One of the 256 colours of xterm.
    Index(u8),
    /// 0x00RRGGBB.
    Rgb(u32),
}

impl Color {
    pub(crate) fn rgb(self, default: u32) -> u32 {
        match self {
            Color::Default => default,
            Color::Index(i) => palette(i),
            Color::Rgb(rgb) => rgb,
        }
    }
}

/// The 256 colours of xterm: 16 named ones, a cube of 6x6x6 and 24 greys.
pub fn palette(index: u8) -> u32 {
    const NAMED: [u32; 16] = [
        0x00_0000, 0xcd_0000, 0x00_cd00, 0xcd_cd00, 0x00_00ee, 0xcd_00cd, 0x00_cdcd, 0xe5_e5e5,
        0x7f_7f7f, 0xff_0000, 0x00_ff00, 0xff_ff00, 0x5c_5cff, 0xff_00ff, 0x00_ffff, 0xff_ffff,
    ];
    let index = u32::from(index);
    match index {
        0..=15 => NAMED[index as usize],
        16..=231 => {
            let n = index - 16;
            let level = |v: u32| if v == 0 { 0 } else { 55 + 40 * v };
            level(n / 36) << 16 | level(n / 6 % 6) << 8 | level(n % 6)
        }
        _ => (8 + 10 * (index - 232)) * 0x01_0101,
    }
}

/// What one cell of the screen holds. The colours are final: bold and inverse are applied
/// when the character is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cell {
    /// The character.
    pub ch: char,
    /// The foreground, 0x00RRGGBB, with `UNDERLINE` in the top byte.
    pub fg: u32,
    /// The background, 0x00RRGGBB.
    pub bg: u32,
}

/// The bit of `Cell::fg` of an underlined character.
pub const UNDERLINE: u32 = 0x0100_0000;

impl Cell {
    /// A space in the default colours.
    pub const BLANK: Cell = Cell {
        ch: ' ',
        fg: FOREGROUND,
        bg: BACKGROUND,
    };

    /// No cell the screen writes: the mark of a place whose pixels are unknown.
    pub(crate) const UNKNOWN: Cell = Cell {
        ch: '\0',
        fg: 0,
        bg: 0,
    };

    /// The same cell with its colours exchanged, as the cursor shows it.
    pub(crate) fn inverted(self) -> Cell {
        Cell {
            ch: self.ch,
            fg: self.bg | (self.fg & UNDERLINE),
            bg: self.fg & !UNDERLINE,
        }
    }
}
