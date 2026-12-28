// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The text console of a frame buffer. A `Screen` holds the text in cells in memory the caller
//! gives, takes the bytes a terminal program writes (`Screen::feed`) and draws the cells that
//! changed into a buffer of pixels (`Screen::draw`). The buffer is written and never read, so it
//! may be write-combined device memory. The library allocates nothing and calls no kernel.
//!
//! The sequences are a subset of xterm (`TERM=xterm-256color`):
//!
//! - C0: BS, HT (stops every 8 columns), LF, VT, FF, CR; BEL, SO, SI and DEL do nothing.
//!   LF moves down alone, as on a terminal behind a PTY: a caller that feeds lines of the
//!   kernel log adds the CR.
//! - `ESC 7`, `ESC 8` (save and restore the cursor and the colours), `ESC M` (up, scrolling at
//!   the top of the region), `ESC c` (reset).
//! - `CSI` `A` `B` `C` `D` `G` `d` `H` `f` (the cursor), `J` `K` (erase), `L` `M` (lines), `P`
//!   `@` `X` (characters), `r` (scroll region), `s` `u` (cursor), `6n` (where is the cursor),
//!   `m` (bold, underline, inverse; 16, 256 and 24-bit colours).
//! - `CSI ? 1 h/l` (application cursor keys, for the writer of the keys), `? 25` (cursor), `? 7` (autowrap), `? 1049` (the second screen).
//! - UTF-8. An invalid form gives U+FFFD.
//!
//! Every other sequence is consumed whole and does nothing. A character the font has no glyph of
//! is drawn as a frame. Every character takes one cell.

#![cfg_attr(not(test), no_std)]

mod cell;
mod draw;
pub mod font;
pub mod handoff;
mod parser;
mod screen;

pub use cell::{BACKGROUND, Cell, FOREGROUND, UNDERLINE, palette};
pub use draw::{Format, Layout, MAX_SIDE, MIN_SIDE};
pub use screen::{MAX_COLS, MAX_ROWS, Screen};

#[cfg(test)]
mod tests;
