// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The wait for the seal of a frozen layer (`proto_layer::Method::Sealed`, #839). FREEZE answers at
//! the commit with the layer unsealed, and the operator waits for the seal with a long operation of
//! its own: a key in the table of the long operations of the service (the sixteen places of the
//! waiters of the programs, `copy::Waiters`, are another table and stay as they are). The key is
//! told when the layer is sealed, when its seal failed, or when the layer was removed before it.
//! Each wait keeps the level of its client, which the hasher is lent while it waits (#1253).

use crate::hashing::SealState;
use proto_layer as l;

/// The keys of `SEALED` the service holds at once: at most the places of its long operations.
pub const PLACES: usize = 8;

/// One wait: the session, the key, the layer and the level of the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wait {
    pub label: u64,
    pub key: u64,
    pub layer: u8,
    pub level: u8,
}

/// The keys of `SEALED` that wait.
pub struct SealWaits {
    held: [Option<Wait>; PLACES],
}

impl Default for SealWaits {
    fn default() -> Self {
        SealWaits::new()
    }
}

impl SealWaits {
    pub const fn new() -> SealWaits {
        SealWaits {
            held: [None; PLACES],
        }
    }

    /// Holds the key `key` of the session `label` for the layer, for a request at `level`. False
    /// when the table is full.
    pub fn add(&mut self, label: u64, key: u64, layer: u8, level: u8) -> bool {
        match self.held.iter_mut().find(|h| h.is_none()) {
            Some(place) => {
                *place = Some(Wait {
                    label,
                    key,
                    layer,
                    level,
                });
                true
            }
            None => false,
        }
    }

    /// The key is cancelled: it stops waiting (the seal goes on). Whether it was held.
    pub fn cancel(&mut self, label: u64, key: u64) -> bool {
        for place in &mut self.held {
            if place.is_some_and(|w| w.label == label && w.key == key) {
                *place = None;
                return true;
            }
        }
        false
    }

    /// The session went: its keys go.
    pub fn drop_label(&mut self, label: u64) {
        for place in &mut self.held {
            if place.is_some_and(|w| w.label == label) {
                *place = None;
            }
        }
    }

    /// The highest level of the clients that wait. 0 with none. With `break-layerd-sealed-unlent`
    /// no wait has a level.
    pub fn level(&self) -> u8 {
        if cfg!(feature = "break-layerd-sealed-unlent") {
            return 0;
        }
        self.held
            .iter()
            .flatten()
            .map(|w| w.level)
            .max()
            .unwrap_or(0)
    }

    pub fn len(&self) -> usize {
        self.held.iter().flatten().count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The next key whose wait is over, taken out, with its result (the loop that tells them needs no
    /// array of results: a step that holds the copy of the composition counts every byte). With
    /// `break-layerd-sealed-untold` none is ever over.
    pub fn next_over(
        &mut self,
        state: impl Fn(u8) -> SealState,
    ) -> Option<(u64, u64, Result<l::Sealed, u32>)> {
        if cfg!(feature = "break-layerd-sealed-untold") {
            return None;
        }
        for place in &mut self.held {
            let Some(w) = *place else {
                continue;
            };
            let result = match state(w.layer) {
                SealState::Ready(record) => Ok(record),
                SealState::Failed(code) => Err(code),
                SealState::NotFound => Err(l::NOT_FOUND),
                SealState::NotFrozen => Err(l::NOT_FROZEN),
                SealState::Wait => continue,
            };
            *place = None;
            return Some((w.label, w.key, result));
        }
        None
    }

    /// The keys whose wait is over, taken out: each with its result, the `Sealed` record or the code
    /// of the failure. `state` says what the layer of a key is now. With `break-layerd-sealed-untold`
    /// none is ever over.
    pub fn over(
        &mut self,
        state: impl Fn(u8) -> SealState,
        mut told: impl FnMut(u64, u64, Result<l::Sealed, u32>),
    ) {
        if cfg!(feature = "break-layerd-sealed-untold") {
            return;
        }
        for place in &mut self.held {
            let Some(w) = *place else {
                continue;
            };
            let result = match state(w.layer) {
                SealState::Ready(record) => Ok(record),
                SealState::Failed(code) => Err(code),
                SealState::NotFound => Err(l::NOT_FOUND),
                SealState::NotFrozen => Err(l::NOT_FROZEN),
                SealState::Wait => continue,
            };
            *place = None;
            told(w.label, w.key, result);
        }
    }
}
