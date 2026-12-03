// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The layers LIST tells and the layer a word of the command line names.

use crate::cli::Which;
use alloc::string::String;
use alloc::vec::Vec;
use proto_layer as l;

const ZERO: [u8; 32] = [0; 32];

/// What kind of entry LIST gave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The lower set: the packages of the image and of the store.
    Packages,
    Frozen,
    Live,
}

/// An entry of LIST, owned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layer {
    pub number: u32,
    pub kind: Kind,
    pub sealed: bool,
    pub deferred: bool,
    /// Its files are being removed (a REMOVE or a SQUASH took it).
    pub removing: bool,
    /// It is the new layer of a SQUASH under way.
    pub squash: bool,
    pub damaged: bool,
    pub root: [u8; 32],
    pub chain: [u8; 32],
    pub bytes: u64,
    pub time: u64,
    pub note: String,
}

impl Layer {
    pub fn from_entry(e: &l::Entry<'_>) -> Layer {
        Layer {
            number: e.number,
            kind: match e.kind {
                l::KIND_PACKAGES => Kind::Packages,
                l::KIND_LIVE => Kind::Live,
                _ => Kind::Frozen,
            },
            sealed: e.flags & l::ENTRY_SEALED != 0,
            deferred: e.flags & l::ENTRY_DEFERRED != 0,
            removing: e.flags & l::ENTRY_REMOVING != 0,
            squash: e.flags & l::ENTRY_SQUASH != 0,
            damaged: e.flags & l::ENTRY_DAMAGED != 0,
            root: e.root,
            chain: e.chain,
            bytes: e.bytes,
            time: e.time,
            note: crate::output::printable(e.note),
        }
    }

    /// Whether the layer has a chain id a word can name.
    pub fn has_chain(&self) -> bool {
        self.kind == Kind::Frozen && self.chain != ZERO
    }
}

/// The layer a word names, as the service is asked for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    pub number: u32,
    pub selector: l::Selector,
}

/// Why no layer was found for a word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Miss {
    /// No layer has a chain id that begins so.
    None,
    /// More than one does.
    Several,
}

/// Whether the word needs LIST to be looked up (a chain id), where a number does not.
pub fn needs_list(which: &Which) -> bool {
    matches!(which, Which::Chain(_))
}

/// The layer a number names (the service says NOT_FOUND for one it does not hold).
pub fn by_number(n: u8) -> Target {
    Target {
        number: u32::from(n),
        selector: l::Selector::Number(u32::from(n)),
    }
}

/// The layer `which` names among `layers`: a number is that layer, a chain id (whole or a prefix)
/// is the one frozen layer whose chain id begins so.
pub fn resolve(which: &Which, layers: &[Layer]) -> Result<Target, Miss> {
    let digest = match which {
        Which::Number(n) => return Ok(by_number(*n)),
        Which::Chain(d) => d,
    };
    let mut found = layers
        .iter()
        .filter(|x| x.has_chain() && digest.matches(&x.chain));
    match (found.next(), found.next()) {
        (Some(x), None) => Ok(Target {
            number: x.number,
            selector: l::Selector::Chain(x.chain),
        }),
        (None, _) => Err(Miss::None),
        (Some(_), Some(_)) => Err(Miss::Several),
    }
}

/// The layers `check all` goes through, in the order of LIST: the frozen layers of the main stack
/// (the ones the service's own `all` takes; a deferred layer, a layer that is being removed and the
/// new layer of a SQUASH are left out), each as the layer the service is asked for (by its chain id
/// when it has one) and whether it is sealed.
pub fn checkable(layers: &[Layer]) -> Vec<(Target, bool)> {
    layers
        .iter()
        .filter(|x| x.kind == Kind::Frozen && !x.deferred && !x.removing && !x.squash)
        .map(|x| {
            let target = if x.has_chain() {
                Target {
                    number: x.number,
                    selector: l::Selector::Chain(x.chain),
                }
            } else {
                by_number(x.number as u8)
            };
            (target, x.sealed)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Digest;

    fn frozen(number: u32, chain_byte: u8, deferred: bool, sealed: bool) -> Layer {
        Layer {
            number,
            kind: Kind::Frozen,
            sealed,
            deferred,
            removing: false,
            squash: false,
            damaged: false,
            root: if sealed { [chain_byte; 32] } else { ZERO },
            chain: if sealed { [chain_byte; 32] } else { ZERO },
            bytes: 0,
            time: 0,
            note: String::new(),
        }
    }

    fn word(bytes: [u8; 32], digits: usize) -> Which {
        let text: String = bytes.iter().map(|b| alloc::format!("{b:02x}")).collect();
        Which::Chain(Digest::parse(&text[..digits]).unwrap())
    }

    #[test]
    fn a_number_needs_no_list() {
        let t = resolve(&Which::Number(7), &[]).unwrap();
        assert_eq!(t.number, 7);
        assert_eq!(t.selector, l::Selector::Number(7));
        assert!(!needs_list(&Which::Number(7)));
        assert!(needs_list(&word([1; 32], 12)));
    }

    #[test]
    fn a_prefix_names_one_layer_or_none_or_several() {
        let layers = [
            frozen(0, 0x11, false, true),
            frozen(1, 0x12, false, true),
            frozen(2, 0x13, true, true),
            frozen(3, 0x00, false, false),
        ];
        let t = resolve(&word([0x12; 32], 12), &layers).unwrap();
        assert_eq!((t.number, t.selector), (1, l::Selector::Chain([0x12; 32])));
        // A deferred layer is named like any other.
        assert_eq!(resolve(&word([0x13; 32], 64), &layers).unwrap().number, 2);
        // None: a prefix nobody has, and the zero chain of an unsealed layer.
        assert_eq!(resolve(&word([0x14; 32], 12), &layers), Err(Miss::None));
        assert_eq!(resolve(&word([0; 32], 12), &layers), Err(Miss::None));
        // Several: two layers whose ids begin with the same twelve digits.
        let mut two = layers.to_vec();
        two[1].chain[20] = 9;
        two[0].chain = [0x12; 32];
        let first = {
            let mut c = [0x12; 32];
            c[25] = 7;
            c
        };
        two[0].chain = first;
        assert_eq!(resolve(&word([0x12; 32], 12), &two), Err(Miss::Several));
        // The whole id tells them apart.
        assert_eq!(resolve(&word(first, 64), &two).unwrap().number, 0);
    }

    #[test]
    fn the_lower_set_and_the_live_layer_have_no_chain_id() {
        let mut live = frozen(4, 0x22, false, true);
        live.kind = Kind::Live;
        let mut packages = frozen(0, 0x22, false, true);
        packages.kind = Kind::Packages;
        assert!(!live.has_chain() && !packages.has_chain());
        assert_eq!(
            resolve(&word([0x22; 32], 12), &[live, packages]),
            Err(Miss::None)
        );
    }

    #[test]
    fn check_all_takes_the_sealed_and_unsealed_frozen_layers_of_the_main_stack() {
        let mut live = frozen(5, 0, false, false);
        live.kind = Kind::Live;
        let layers = [
            frozen(0, 1, false, true),
            frozen(1, 2, true, true),
            frozen(2, 0, false, false),
            live,
        ];
        let got: Vec<(u32, bool)> = checkable(&layers)
            .iter()
            .map(|(t, sealed)| (t.number, *sealed))
            .collect();
        assert_eq!(got, [(0, true), (2, false)]);
        // A sealed layer is asked for by its chain id, so the order names the layer the operator did.
        let first = checkable(&layers)[0].0;
        assert_eq!(first.selector, l::Selector::Chain([1; 32]));
        assert_eq!(checkable(&layers)[1].0.selector, l::Selector::Number(2));
        // A layer that is being removed and the new layer of a squash are not the stack's.
        let mut going = layers.to_vec();
        going[0].removing = true;
        going[2].squash = true;
        assert!(checkable(&going).is_empty());
    }

    #[test]
    fn an_entry_becomes_a_layer() {
        let e = l::Entry {
            number: 3,
            kind: l::KIND_FROZEN,
            flags: l::ENTRY_SEALED | l::ENTRY_DAMAGED | l::ENTRY_REMOVING,
            parent: 2,
            composition: 0,
            root: [5; 32],
            chain: [6; 32],
            lower: ZERO,
            bytes: 42,
            time: 99,
            note: b"a\x01b",
        };
        let x = Layer::from_entry(&e);
        assert_eq!(
            (x.number, x.kind, x.sealed, x.damaged),
            (3, Kind::Frozen, true, true)
        );
        assert_eq!((x.bytes, x.time, x.note.as_str()), (42, 99, "a?b"));
        assert!(x.has_chain() && !x.deferred);
    }
}
