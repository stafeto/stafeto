// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A set of descriptions, a bit each.

use super::DESCRIPTIONS;

const WORDS: usize = DESCRIPTIONS.div_ceil(128);

#[derive(Clone, Copy)]
pub(super) struct Mask([u128; WORDS]);

impl Mask {
    pub const EMPTY: Mask = Mask([0; WORDS]);

    pub fn insert(&mut self, i: usize) {
        self.0[i / 128] |= 1 << (i % 128);
    }

    pub fn remove(&mut self, i: usize) {
        self.0[i / 128] &= !(1 << (i % 128));
    }

    pub fn has(&self, i: usize) -> bool {
        self.0[i / 128] & (1 << (i % 128)) != 0
    }

    pub fn count(&self) -> usize {
        self.0.iter().map(|w| w.count_ones() as usize).sum()
    }

    pub fn union(mut self, other: Mask) -> Mask {
        for (mine, theirs) in self.0.iter_mut().zip(other.0) {
            *mine |= theirs;
        }
        self
    }

    /// The members of `self` that `other` has not.
    pub fn without(mut self, other: Mask) -> Mask {
        for (mine, theirs) in self.0.iter_mut().zip(other.0) {
            *mine &= !theirs;
        }
        self
    }
}
