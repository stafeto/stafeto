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

/// The cells one step rewrites at most, about: a byte that clears the screen rewrites two
/// tables of it.
pub const FEED_CELLS: usize = 2048;
/// The bytes of the picture one step writes at most, about.
pub const DRAW_BYTES: usize = 32 * 1024;
/// After a step that worked for `t` the next one starts `PAUSE * t` later at the earliest, so
/// the service takes at most a tenth of its CPU whatever comes.
pub const PAUSE: u64 = 9;
/// Between the starts of two frames: 60 a second at most.
pub const FRAME_NS: u64 = 16_666_667;
/// Between two looks at a quiet log.
pub const IDLE_NS: u64 = 50_000_000;

/// The grid of the service on `layout`.
pub fn grid(layout: &Layout) -> (usize, usize) {
    let (cols, rows) = layout.grid();
    (cols.min(MAX_COLS), rows.min(MAX_ROWS))
}

/// The bytes of text the service holds between steps: the worst of one batch of the log.
pub const PENDING: usize = 8 * 1024;

/// CAN: it ends a sequence or a string of the parser and writes nothing.
const CANCEL: u8 = 0x18;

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

/// Text of the log that waits for the screen. Each line feed gets a cancel and a carriage return
/// before it: the cancel ends a control string a program left open (`ESC ]` with no end), which
/// would hide every line after it.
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
            let need = if b == b'\n' { 3 } else { 1 };
            if self.len + need > PENDING {
                return;
            }
            if b == b'\n' {
                self.bytes[self.len..self.len + 2].copy_from_slice(&[CANCEL, b'\r']);
                self.len += 2;
            }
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
    /// front, and the region, the colours, the cursor and the wrap are those of the start.
    pub fn restore(&mut self) {
        (self.len, self.at) = (0, 0);
        self.push_terminal(b"\x18\x1b[?1049l\x1b[r\x1b[m\x1b[?25h\x1b[?7h\r\n");
    }

    /// Gives `screen` what waits, up to about FEED_CELLS cells rewritten. What the terminal
    /// answers to a question in those bytes (`ESC [6n`) goes to `reply`. Returns whether it
    /// took anything.
    pub fn feed(&mut self, screen: &mut Screen, reply: &mut dyn FnMut(&[u8])) -> bool {
        if self.is_empty() {
            return false;
        }
        let taken = screen.feed(&self.bytes[self.at..self.len], FEED_CELLS, reply);
        self.at += taken;
        taken > 0
    }
}

impl Default for Pending {
    fn default() -> Self {
        Self::new()
    }
}

/// The frames of the service: when a drawing starts and goes on, and when to wake again.
#[derive(Default)]
pub struct Pace {
    /// The cells changed since the last frame began.
    pub stale: bool,
    /// A frame is being drawn.
    pub drawing: bool,
    /// When the last frame began.
    frame: u64,
}

impl Pace {
    /// Nothing drawn yet: the first step draws the screen.
    pub const fn new() -> Pace {
        Pace {
            stale: true,
            drawing: false,
            frame: 0,
        }
    }

    /// Whether a step at `now` draws.
    pub fn draws(&mut self, now: u64) -> bool {
        if !self.drawing && self.stale && now >= self.frame + FRAME_NS {
            (self.drawing, self.stale, self.frame) = (true, false, now);
        }
        self.drawing
    }

    /// When the step after one that ran from `began` to `end` starts. `waiting`: text is left to
    /// feed or records to read.
    pub fn next(&self, began: u64, end: u64, waiting: bool) -> u64 {
        let rested = end + PAUSE * end.saturating_sub(began);
        if self.drawing || waiting {
            rested
        } else if self.stale {
            rested.max(self.frame + FRAME_NS)
        } else {
            rested.max(end + IDLE_NS)
        }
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
            pending.feed(&mut screen, &mut |_| {});
        }
    }
    while screen.draw(layout, buf, usize::MAX) {}
    buf.len() >= layout.size()
}

#[cfg(test)]
mod tests;
