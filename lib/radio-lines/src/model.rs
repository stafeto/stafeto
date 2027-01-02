// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The six words as Linux leaves them on the board, with bits set in the fields of other pins, so
//! that a write that touches a neighbour shows.

use super::{Bus, Word};

/// The values after the board's firmware, read on 2 January 2027: every pin of the ports a
/// GPIO pin with a pull down, every pin of the bank of `gio` an input.
pub const FIRMWARE: [(Word, u32); 6] = [
    (Word::Mux08, 0),
    (Word::Mux0c, 0),
    (Word::Pull14, 0x1555_5655),
    (Word::Pull18, 0x0aaa_a595),
    (Word::Data, 0x0050_0002),
    (Word::IoDir, 0xffff_ffff),
];

/// The words an owner that ended with both lines up leaves, after the firmware's.
pub const LEFT_UP: [(Word, u32); 6] = [
    (Word::Mux08, 0x1100_4444),
    (Word::Mux0c, 0x0000_1111),
    (Word::Pull14, 0x2858_8655),
    (Word::Pull18, 0x0aaa_a5aa),
    (Word::Data, 0x3050_0002),
    (Word::IoDir, 0xcfff_ffff),
];

/// The button of the bank, an input: it may change between two reads.
pub const BUTTON: u32 = 1 << 20;

pub struct Model {
    /// `Data` here holds the latches of the outputs.
    words: [u32; 6],
    /// The levels at the pads, which `Data` reads for an input.
    pads: u32,
    /// The writes taken.
    pub writes: u32,
    /// Bits of a word that keep their value whatever is written.
    pub stuck: Option<(Word, u32)>,
    /// Flip the button at each read of `Data`.
    pub button: bool,
    /// Bits of a word that flip at the next write of any word.
    pub disturb: Option<(Word, u32)>,
    /// The reads of `Data` after a write of it that still give the levels before.
    pub lag: u32,
    lagging: u32,
    before: u32,
    /// The time of the timer, and what each write takes of it.
    pub clock: u64,
    pub write_ns: u64,
}

/// The values under Linux: our bits of the pins, and other bits as neighbours.
pub const LINUX: [(Word, u32); 6] = [
    (Word::Mux08, 0x1100_4444),
    (Word::Mux0c, 0x2222_1111),
    (Word::Pull14, 0x2858_8a95),
    (Word::Pull18, 0x0000_556a),
    // Both lines up and driven, as under Linux.
    (Word::Data, 0x7800_8005),
    (Word::IoDir, 0x4f10_8000),
];

impl Default for Model {
    fn default() -> Model {
        Model::new()
    }
}

impl Model {
    /// The words as under Linux.
    pub const fn new() -> Model {
        Model::of(LINUX)
    }

    pub const fn of(values: [(Word, u32); 6]) -> Model {
        let mut words = [0; 6];
        let mut i = 0;
        while i < 6 {
            words[values[i].0 as usize] = values[i].1;
            i += 1;
        }
        Model {
            pads: words[Word::Data as usize],
            words,
            writes: 0,
            stuck: None,
            button: false,
            disturb: None,
            lag: 0,
            lagging: 0,
            before: 0,
            clock: 0,
            write_ns: 0,
        }
    }

    /// What a read of `word` gives.
    pub fn word(&self, word: Word) -> u32 {
        let mut value = self.words[word as usize];
        if word == Word::Data && self.lagging > 0 {
            value = self.before;
        }
        if word != Word::Data {
            return value;
        }
        let inputs = self.words[Word::IoDir as usize];
        value & !inputs | self.pads & inputs
    }

    pub fn set(&mut self, word: Word, value: u32) {
        self.words[word as usize] = value;
        if word == Word::Data {
            self.pads = value;
        }
    }

    /// The latches of the outputs alone: what an input would drive once it is an output.
    pub fn set_latches(&mut self, value: u32) {
        self.words[Word::Data as usize] = value;
    }
}

impl Bus for Model {
    fn read(&mut self, word: Word) -> u32 {
        if self.button && word == Word::Data {
            self.pads ^= BUTTON;
        }
        let value = self.word(word);
        if word == Word::Data {
            self.lagging = self.lagging.saturating_sub(1);
        }
        value
    }

    /// Each question takes 500 ns.
    fn now_ns(&mut self) -> u64 {
        self.clock += 500;
        self.clock
    }

    fn write(&mut self, word: Word, value: u32) {
        self.writes += 1;
        self.clock += self.write_ns;
        let kept = match self.stuck {
            Some((stuck, bits)) if stuck == word => bits,
            _ => 0,
        };
        let old = self.words[word as usize];
        if word == Word::Data && self.lag > 0 {
            self.before = old;
            self.lagging = self.lag;
        }
        self.words[word as usize] = value & !kept | old & kept;
        if let Some((other, bits)) = self.disturb.take() {
            self.words[other as usize] ^= bits;
        }
    }
}
