// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the console on the screen decides apart from its calls (stafeto-design
//! tasks/2026-12-27-pi5-hdmi-design.md, sections 6.3 to 6.5): the size of its grid, the text of
//! the kernel log as the screen takes it, the bounds of one step and the time of the next one.
//! `cargo xtask screen-probe` draws the picture it expects with the same code.

#![cfg_attr(not(test), no_std)]

use textscreen::{Cell, Layout, Screen};

/// The most columns and rows of the service's grid; a bigger buffer keeps margins.
pub const MAX_COLS: usize = 240;
pub const MAX_ROWS: usize = 90;
/// The cells of the biggest grid.
pub const CELLS: usize = Screen::cells_needed(MAX_COLS, MAX_ROWS);

/// The cells one step of the log's intake rewrites at most, about: a byte that clears the
/// screen rewrites two tables of it.
pub const FEED_CELLS: usize = 2048;
/// The same for the output of a terminal, whose writer waits for it: a scrolled line counts a
/// row of cells, so this is about a hundred lines.
pub const TERMINAL_CELLS: usize = 16 * 1024;
/// The bytes of the picture one step writes at most, about.
pub const DRAW_BYTES: usize = 32 * 1024;
/// After an intake that worked for `t` the next one starts `PAUSE * t` later at the earliest,
/// and so does a slice of drawing after a slice. The two clocks together allow about a fifth
/// of a CPU; the budget of the service's record holds it to a tenth at its own level.
pub const PAUSE: u64 = 9;
/// The least pause before the next look at a terminal whose program writes: the terminal
/// service holds its output meanwhile, and a look costs several calls.
pub const LOOK_NS: u64 = 2_000_000;
/// Between the starts of two frames: 30 a second at most.
pub const FRAME_NS: u64 = 33_333_333;
/// Between two looks at a quiet log.
pub const IDLE_NS: u64 = 50_000_000;

/// The grid of the service on `layout`.
pub fn grid(layout: &Layout) -> (usize, usize) {
    let (cols, rows) = layout.grid();
    (cols.min(MAX_COLS), rows.min(MAX_ROWS))
}

/// The bytes of text the service holds between steps. A line feed takes LINE_END and itself, 10
/// bytes. A batch of twelve records of 64 line feeds fits. A record that ends held lines puts out
/// up to console_line::RECORD_OUT (359) bytes, so a batch can carry 4,308 bytes of text, which
/// fits with about 430 line feeds among them. What does not fit of a piece of text is left out,
/// with nothing on the screen to say so; the serial port has it.
pub const PENDING: usize = 8 * 1024;

/// What goes before a line feed of the log: CAN (it ends a sequence or a string of the parser
/// and writes nothing), the cursor saved, the scroll region of the whole screen (which homes the
/// cursor), the cursor restored, a carriage return.
const LINE_END: &[u8] = if cfg!(feature = "break-screen-keep-region") {
    b"\x18\r"
} else {
    b"\x18\x1b7\x1b[r\x1b8\r"
};

/// The counter at which the newest record of the boot log was written. The kernel showed every
/// record written up to it, and the boot log holds it: a ring's copy of such a record is a
/// line the screen has already. The ring of the caller's own CPU says so in no other way
/// (abi::LOG_SHOWN_AT).
#[derive(Default)]
pub struct Shown(u64);

impl Shown {
    pub const fn new() -> Shown {
        Shown(0)
    }

    /// A record of the boot log, written at `time`.
    pub fn boot(&mut self, time: u64) {
        self.0 = self.0.max(time);
    }

    /// Whether a record of a ring, written at `time`, is one of the boot log's.
    pub fn holds(&self, time: u64) -> bool {
        time <= self.0 && !cfg!(feature = "break-screen-boot-twice")
    }
}

/// Text of the log that waits for the screen. Each line feed gets LINE_END before it: the cancel
/// ends a control string a line left open (`ESC ]` with no end), which would hide every line
/// after it, and the reset ends a scroll region a line set (`ESC [ 1;2 r`), which would confine
/// every line after it to those rows.
pub struct Pending {
    bytes: [u8; PENDING],
    len: usize,
    at: usize,
}

impl Pending {
    pub const fn new() -> Pending {
        Pending {
            bytes: [0; PENDING],
            len: 0,
            at: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.at >= self.len
    }

    /// Takes `text` behind what waits; what does not fit is left out.
    pub fn push(&mut self, text: &[u8]) {
        if self.is_empty() {
            (self.len, self.at) = (0, 0);
        }
        for &b in text {
            let before = if b == b'\n' { LINE_END } else { &[] };
            if self.len + before.len() + 1 > PENDING {
                return;
            }
            self.bytes[self.len..self.len + before.len()].copy_from_slice(before);
            self.len += before.len();
            self.bytes[self.len] = b;
            self.len += 1;
        }
    }

    /// The bytes that still fit.
    pub fn room(&self) -> usize {
        PENDING - if self.is_empty() { 0 } else { self.len }
    }

    /// Takes the output of a terminal behind what waits, as it is: the terminal service ends
    /// its lines itself. The caller looked at `room`.
    pub fn push_terminal(&mut self, bytes: &[u8]) {
        if self.is_empty() {
            (self.len, self.at) = (0, 0);
        }
        let n = bytes.len().min(PENDING - self.len);
        self.bytes[self.len..self.len + n].copy_from_slice(&bytes[..n]);
        self.len += n;
    }

    /// Drops what waits of a terminal that is gone and puts in its place the bytes that bring
    /// the screen back to the log: a sequence left open is ended, the first screen comes to the
    /// front, and the region, the colours, the cursor, its keys and the wrap are those of the
    /// start.
    pub fn restore(&mut self) {
        (self.len, self.at) = (0, 0);
        self.push_terminal(b"\x18\x1b[?1049l\x1b[?1l\x1b[r\x1b[m\x1b[?25h\x1b[?7h\r\n");
    }

    /// Gives `screen` what waits, up to about `cells` cells rewritten. What the terminal
    /// answers to a question in those bytes (`ESC [6n`) goes to `reply`. Returns whether it
    /// took anything. What is left moves to the front, so its room is free again.
    pub fn feed(
        &mut self,
        screen: &mut Screen,
        cells: usize,
        reply: &mut dyn FnMut(&[u8]),
    ) -> bool {
        if self.is_empty() {
            return false;
        }
        let taken = screen.feed(&self.bytes[self.at..self.len], cells, reply);
        self.at += taken;
        self.bytes.copy_within(self.at..self.len, 0);
        (self.len, self.at) = (self.len - self.at, 0);
        taken > 0
    }
}

impl Default for Pending {
    fn default() -> Self {
        Self::new()
    }
}

/// The two clocks of the service: when it takes text in and when it draws. Neither waits for
/// the other, so a flood of text skips pictures and holds its writer no longer than its bytes
/// take.
#[derive(Default)]
pub struct Pace {
    /// There is or may be text to take.
    wanted: bool,
    /// The earliest time of the next intake.
    intake_at: u64,
    /// When the last intake ended.
    looked: u64,
    /// The cells changed since the last frame began.
    stale: bool,
    /// A frame is being drawn: one pass over the rows.
    drawing: bool,
    /// When the last frame began.
    frame: u64,
    /// The earliest time of the next slice of a frame.
    draw_at: u64,
}

impl Pace {
    /// Nothing drawn yet: the first step takes text and draws the screen.
    pub const fn new() -> Pace {
        Pace {
            wanted: true,
            intake_at: 0,
            looked: 0,
            stale: true,
            drawing: false,
            frame: 0,
            draw_at: 0,
        }
    }

    /// A terminal told that it has output.
    pub fn told(&mut self) {
        self.wanted = true;
    }

    /// Whether a step at `now` takes text in: there is some and the rest after the last intake
    /// is over, or the last look is `IDLE_NS` old.
    pub fn takes(&self, now: u64) -> bool {
        if cfg!(feature = "break-screen-draw-per-line") && (self.drawing || self.stale) {
            return false;
        }
        now >= self.intake_at && (self.wanted || now >= self.looked + IDLE_NS)
    }

    /// An intake ran from `began` to `end`. `changed`: cells changed. `more`: text is left, so
    /// the next look comes by the timer, `least` later at the earliest.
    pub fn took(&mut self, began: u64, end: u64, changed: bool, more: bool, least: u64) {
        self.stale |= changed;
        self.wanted = more;
        let rest = PAUSE * end.saturating_sub(began);
        self.intake_at = end + if more { rest.max(least) } else { rest };
        self.looked = end;
    }

    /// Whether a step at `now` draws a slice, and starts the frame it belongs to.
    pub fn draws(&mut self, now: u64) -> bool {
        if !self.drawing && self.stale && now >= self.frame + FRAME_NS {
            (self.drawing, self.stale, self.frame) = (true, false, now);
        }
        self.drawing && now >= self.draw_at
    }

    /// A slice ran from `began` to `end`. `more`: the frame's pass has not reached its end.
    pub fn drew(&mut self, began: u64, end: u64, more: bool) {
        self.drawing = more;
        self.draw_at = end + PAUSE * end.saturating_sub(began);
    }

    /// When the timer wakes the service next.
    pub fn next(&self) -> u64 {
        let intake = if self.wanted {
            self.intake_at
        } else {
            self.intake_at.max(self.looked + IDLE_NS)
        };
        let draw = if self.drawing {
            self.draw_at
        } else if self.stale {
            self.draw_at.max(self.frame + FRAME_NS)
        } else {
            u64::MAX
        };
        intake.min(draw)
    }
}

/// The picture the service draws after `text` on a buffer of `layout`: the text as the log
/// gives it, with `\n` at the ends of its lines. `cells` holds at least CELLS.
pub fn render(layout: &Layout, text: &[u8], buf: &mut [u8], cells: &mut [Cell]) -> bool {
    let (cols, rows) = grid(layout);
    let Some(mut screen) = Screen::new(cols, rows, cells) else {
        return false;
    };
    let mut pending = Pending::new();
    for line in text.split_inclusive(|&b| b == b'\n') {
        pending.push(line);
        while !pending.is_empty() {
            pending.feed(&mut screen, FEED_CELLS, &mut |_| {});
        }
    }
    while screen.draw(layout, buf, usize::MAX) {}
    buf.len() >= layout.size()
}

#[cfg(test)]
mod tests;
