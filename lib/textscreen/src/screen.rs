// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The grid of cells and what the sequences do to it. A row of the screen is found through a
//! table of row numbers, so a scroll moves numbers and leaves the cells where they are.

use crate::cell::{BACKGROUND, Cell, Color, FOREGROUND, UNDERLINE};
use crate::parser::Parser;

/// The most columns of a screen (4096 pixels of the 8x16 font).
pub const MAX_COLS: usize = 512;
/// The most rows of a screen.
pub const MAX_ROWS: usize = 256;

/// The colours and attributes the next character takes.
#[derive(Clone, Copy, Default)]
pub(crate) struct Pen {
    pub fg: Color,
    pub bg: Color,
    pub bold: bool,
    pub underline: bool,
    pub inverse: bool,
}

#[derive(Clone, Copy, Default)]
struct Saved {
    row: usize,
    col: usize,
    pen: Pen,
}

/// A screen of text over cells of the caller.
pub struct Screen<'a> {
    pub(crate) cols: usize,
    pub(crate) rows: usize,
    /// Three tables of `cols * rows` cells: the first screen, the second one and what the
    /// pixels show.
    cells: &'a mut [Cell],
    /// For each of the two screens, the place in its table of each row from the top.
    order: [[u16; MAX_ROWS]; 2],
    pub(crate) alternate: bool,
    pub(crate) row: usize,
    pub(crate) col: usize,
    /// The last column was written and the next character goes to the next row.
    pending: bool,
    pub(crate) pen: Pen,
    saved: [Saved; 2],
    /// The first and last row of the scroll region.
    pub(crate) top: usize,
    pub(crate) bottom: usize,
    pub(crate) autowrap: bool,
    pub(crate) application_cursor: bool,
    pub(crate) cursor_shown: bool,
    /// Rows whose pixels may differ from their cells.
    pub(crate) dirty: [bool; MAX_ROWS],
    /// The row the pixels show the cursor on.
    pub(crate) cursor_drawn: usize,
    /// The row and column the next drawing step of the pass starts at.
    pub(crate) next: (usize, usize),
    /// The margins beside and below the grid are to be painted.
    pub(crate) margins: bool,
    pub(crate) parser: Parser,
    /// The cells rewritten since `feed` was called.
    pub(crate) touched: usize,
}

impl<'a> Screen<'a> {
    /// The cells a screen of `cols` by `rows` needs.
    pub const fn cells_needed(cols: usize, rows: usize) -> usize {
        3 * cols * rows
    }

    /// A blank screen. `None` when a side is zero or above its limit, or `cells` is shorter
    /// than `cells_needed`.
    pub fn new(cols: usize, rows: usize, cells: &'a mut [Cell]) -> Option<Screen<'a>> {
        if cols == 0 || cols > MAX_COLS || rows == 0 || rows > MAX_ROWS {
            return None;
        }
        let cells = cells.get_mut(..Self::cells_needed(cols, rows))?;
        let mut screen = Screen {
            cols,
            rows,
            cells,
            order: [[0; MAX_ROWS]; 2],
            alternate: false,
            row: 0,
            col: 0,
            pending: false,
            pen: Pen::default(),
            saved: [Saved::default(); 2],
            top: 0,
            bottom: rows - 1,
            autowrap: true,
            application_cursor: false,
            cursor_shown: true,
            dirty: [false; MAX_ROWS],
            cursor_drawn: 0,
            next: (0, 0),
            margins: true,
            parser: Parser::default(),
            touched: 0,
        };
        screen.reset();
        screen.invalidate();
        Some(screen)
    }

    /// The columns and rows.
    pub fn size(&self) -> (usize, usize) {
        (self.cols, self.rows)
    }

    /// The row and column of the cursor, from 0.
    pub fn cursor(&self) -> (usize, usize) {
        (self.row, self.col)
    }

    /// Whether the cursor is shown.
    pub fn cursor_shown(&self) -> bool {
        self.cursor_shown
    }

    /// The cell at `row` and `col` of the screen in front.
    pub fn cell(&self, row: usize, col: usize) -> Option<Cell> {
        (row < self.rows && col < self.cols).then(|| self.cells[self.index(row, col)])
    }

    /// The pixels are unknown: everything is drawn again, the margins too. For a buffer another
    /// program drew into.
    pub fn invalidate(&mut self) {
        let size = self.cols * self.rows;
        self.cells[2 * size..].fill(Cell::UNKNOWN);
        self.dirty[..self.rows].fill(true);
        self.margins = true;
        self.next = (0, 0);
    }

    fn index(&self, row: usize, col: usize) -> usize {
        let table = usize::from(self.alternate);
        table * self.cols * self.rows + usize::from(self.order[table][row]) * self.cols + col
    }

    pub(crate) fn shown(&mut self, row: usize, col: usize) -> &mut Cell {
        let at = 2 * self.cols * self.rows + row * self.cols + col;
        &mut self.cells[at]
    }

    /// The cells of one row of the screen in front.
    fn line(&mut self, row: usize) -> &mut [Cell] {
        self.dirty[row] = true;
        let at = self.index(row, 0);
        &mut self.cells[at..at + self.cols]
    }

    /// The cell an erase leaves: a space on the background in use.
    fn blank(&self) -> Cell {
        Cell {
            ch: ' ',
            fg: FOREGROUND,
            bg: self.pen.bg.rgb(BACKGROUND),
        }
    }

    pub(crate) fn erase(&mut self, row: usize, from: usize, to: usize) {
        let blank = self.blank();
        let to = to.min(self.cols);
        // As xterm does, an erase drops a wrap that waits.
        self.pending = false;
        self.touched += to - from.min(to);
        self.line(row)[from.min(to)..to].fill(blank);
    }

    pub(crate) fn erase_rows(&mut self, from: usize, to: usize) {
        for row in from..to.min(self.rows) {
            self.erase(row, 0, self.cols);
        }
    }

    /// Moves the rows `from..=to` up by `n`; blank rows come in at the bottom.
    pub(crate) fn scroll_up(&mut self, from: usize, to: usize, n: usize) {
        let n = n.min(to + 1 - from);
        self.order[usize::from(self.alternate)][from..=to].rotate_left(n);
        self.erase_rows(to + 1 - n, to + 1);
        self.dirty[from..=to].fill(true);
    }

    /// Moves the rows `from..=to` down by `n`; blank rows come in at the top.
    pub(crate) fn scroll_down(&mut self, from: usize, to: usize, n: usize) {
        let n = n.min(to + 1 - from);
        self.order[usize::from(self.alternate)][from..=to].rotate_right(n);
        self.erase_rows(from, from + n);
        self.dirty[from..=to].fill(true);
    }

    /// The cursor to `row` and `col`, both held inside the screen.
    pub(crate) fn go(&mut self, row: usize, col: usize) {
        let (mut last_row, mut last_col) = (self.rows - 1, self.cols - 1);
        if cfg!(feature = "break-text-cursor-clamp") {
            (last_row, last_col) = (usize::MAX, usize::MAX);
        }
        self.row = row.min(last_row);
        self.col = col.min(last_col);
        self.pending = false;
    }

    /// Up by `n` rows, stopping at the top of the region when the cursor starts inside it.
    pub(crate) fn up(&mut self, n: usize) {
        let limit = if self.row >= self.top { self.top } else { 0 };
        self.go(self.row.saturating_sub(n).max(limit), self.col);
    }

    pub(crate) fn down(&mut self, n: usize) {
        let limit = if self.row <= self.bottom {
            self.bottom
        } else {
            self.rows - 1
        };
        self.go(self.row.saturating_add(n).min(limit), self.col);
    }

    pub(crate) fn line_feed(&mut self) {
        self.pending = false;
        if self.row == self.bottom {
            let (mut top, mut bottom) = (self.top, self.bottom);
            if cfg!(feature = "break-text-scroll-region") {
                (top, bottom) = (0, self.rows - 1);
            }
            self.scroll_up(top, bottom, 1);
        } else if self.row + 1 < self.rows {
            self.row += 1;
        }
    }

    pub(crate) fn reverse_index(&mut self) {
        self.pending = false;
        if self.row == self.top {
            self.scroll_down(self.top, self.bottom, 1);
        } else {
            self.row = self.row.saturating_sub(1);
        }
    }

    pub(crate) fn print(&mut self, ch: char) {
        if self.pending && self.autowrap {
            self.col = 0;
            self.line_feed();
        }
        let mut fg = self.pen.fg;
        if let (true, Color::Index(i @ 0..=7)) = (self.pen.bold, fg) {
            fg = Color::Index(i + 8);
        }
        let mut cell = Cell {
            ch,
            fg: fg.rgb(FOREGROUND),
            bg: self.pen.bg.rgb(BACKGROUND),
        };
        if self.pen.inverse {
            cell = cell.inverted();
        }
        if self.pen.underline {
            cell.fg |= UNDERLINE;
        }
        let col = self.col;
        self.touched += 1;
        self.line(self.row)[col] = cell;
        if col + 1 < self.cols {
            self.col = col + 1;
        } else {
            self.pending = true;
        }
    }

    pub(crate) fn tab(&mut self) {
        self.go(self.row, (self.col / 8 + 1) * 8);
    }

    pub(crate) fn insert_chars(&mut self, n: usize) {
        let (col, blank) = (self.col, self.blank());
        let n = n.min(self.cols - col);
        self.touched += self.cols - col;
        let tail = &mut self.line(self.row)[col..];
        tail.rotate_right(n);
        tail[..n].fill(blank);
        self.pending = false;
    }

    pub(crate) fn delete_chars(&mut self, n: usize) {
        let (col, blank) = (self.col, self.blank());
        let n = n.min(self.cols - col);
        self.touched += self.cols - col;
        let tail = &mut self.line(self.row)[col..];
        tail.rotate_left(n);
        let len = tail.len();
        tail[len - n..].fill(blank);
        self.pending = false;
    }

    pub(crate) fn insert_lines(&mut self, n: usize) {
        if (self.top..=self.bottom).contains(&self.row) {
            self.scroll_down(self.row, self.bottom, n);
            self.go(self.row, 0);
        }
    }

    pub(crate) fn delete_lines(&mut self, n: usize) {
        if (self.top..=self.bottom).contains(&self.row) {
            self.scroll_up(self.row, self.bottom, n);
            self.go(self.row, 0);
        }
    }

    /// The scroll region, rows counted from 0; a region of less than two rows is refused.
    pub(crate) fn region(&mut self, top: usize, bottom: usize) {
        let bottom = bottom.min(self.rows - 1);
        if top < bottom {
            (self.top, self.bottom) = (top, bottom);
            self.go(0, 0);
        }
    }

    pub(crate) fn save_cursor(&mut self) {
        self.saved[usize::from(self.alternate)] = Saved {
            row: self.row,
            col: self.col,
            pen: self.pen,
        };
    }

    pub(crate) fn restore_cursor(&mut self) {
        let saved = self.saved[usize::from(self.alternate)];
        self.pen = saved.pen;
        self.go(saved.row, saved.col);
    }

    /// Whether the program asked for the application cursor keys (`CSI ? 1 h`): the arrows it
    /// reads begin with `ESC O` then.
    pub fn application_cursor(&self) -> bool {
        self.application_cursor
    }

    /// `CSI ? 1049`: the first screen and its cursor are kept while the second one is in front.
    pub(crate) fn second_screen(&mut self, on: bool) {
        if on == self.alternate {
            return;
        }
        if on {
            self.save_cursor();
            self.alternate = true;
            self.erase_rows(0, self.rows);
        } else {
            self.alternate = false;
            if !cfg!(feature = "break-text-alt") {
                self.restore_cursor();
            }
            self.dirty[..self.rows].fill(true);
        }
        self.pending = false;
    }

    /// `ESC c`: the state of a new screen. The pixels stay known.
    pub(crate) fn reset(&mut self) {
        for table in &mut self.order {
            for (row, place) in table.iter_mut().enumerate() {
                *place = row as u16;
            }
        }
        let size = self.cols * self.rows;
        self.touched += 2 * size;
        self.cells[..2 * size].fill(Cell::BLANK);
        self.alternate = false;
        self.pen = Pen::default();
        self.saved = [Saved::default(); 2];
        (self.top, self.bottom) = (0, self.rows - 1);
        self.autowrap = true;
        self.application_cursor = false;
        self.cursor_shown = true;
        self.dirty[..self.rows].fill(true);
        self.go(0, 0);
    }
}
