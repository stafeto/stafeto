// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The writes of COMPOSITION, all made by the worker thread (the layered file system, step C5
//! part B): a FREEZE, the seal of a layer, the flag `damaged`, the raise of the root at the start
//! and the first write on a volume that has none. The loop holds the lock of the changes from the
//! order to the end, so the composition the worker was given is the one on the volume.
//!
//! `write` is the one helper: the text under a temporary name, a second open for the sync, the
//! rename that commits it, and the sync of the new file. A cut before the rename leaves the old
//! composition; a cut after it leaves the new one.

use crate::composition::{Composition, MAX_TEXT, Note};
use crate::names::{COMPOSITION, COMPOSITION_TMP, layer_root};
use crate::volume::{Bulk, R};
use proto_data as d;
use proto_layer as l;
use proto_wire::Status;

/// What the worker is asked to write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A FREEZE: the live layer is frozen with the note, and a new live layer stands on it.
    Freeze(Note),
    /// The layer `layer` is sealed with its root, chain id and bytes.
    Seal {
        layer: u8,
        root: [u8; 32],
        chain: [u8; 32],
        bytes: u64,
    },
    /// The layer is marked damaged or healthy.
    Damaged { layer: u8, damaged: bool },
    /// The manifest of the layer did not match: it and the layers above go to the deferred ones.
    Raise { layer: u8 },
    /// The composition as it is (the first write on a volume).
    As,
}

/// What the worker needs: the composition as the loop has it, and what to write.
#[derive(Clone, Copy)]
pub struct Order {
    pub composition: Composition,
    pub kind: Kind,
}

/// How a job ended: the new composition, or the code of the failure. `committed` says the rename
/// was made (whatever came after it).
#[derive(Clone, Copy)]
pub struct Ended {
    pub composition: Composition,
    pub code: u32,
    pub committed: bool,
    /// The sync after the rename failed: the composition is the new one, and its rename may not
    /// be durable yet.
    pub sync_failed: bool,
    /// READ_ONLY for the layer just frozen was refused: descriptions may change its files.
    pub read_only_failed: bool,
}

pub fn code_of(status: Status) -> u32 {
    match status {
        Status::Unknown(c) if c == d::NO_SPACE => l::NO_SPACE,
        _ => l::IO,
    }
}

/// Writes `composition` as the COMPOSITION of the volume; `Ok(sync_failed)` once the rename was
/// made. A failure before the rename leaves no temporary file.
pub fn write<B: Bulk>(bulk: &mut B, composition: &Composition) -> R<bool> {
    let mut text = [0u8; MAX_TEXT];
    let len = composition.render(&mut text);
    let undo = |bulk: &mut B, e: Status| {
        let _ = bulk.unlink(COMPOSITION_TMP);
        Err(e)
    };
    let written = (|| {
        let h = bulk.open(COMPOSITION_TMP, d::WRITE | d::CREATE | d::TRUNCATE, 0o600)?;
        let result = (|| {
            let mut at = 0;
            while at < len {
                let k = bulk.write(h, &text[at..len])?;
                if k == 0 {
                    return Err(Status::Unknown(d::NO_SPACE));
                }
                at += k;
            }
            Ok(())
        })();
        let closed = bulk.close(h);
        result.and(closed)
    })();
    if let Err(e) = written {
        return undo(bulk, e);
    }
    // The file is not durable until it is synced: its handle is opened again for the sync, so the
    // bytes and the directories made before it reach the volume before the rename.
    if let Err(e) = sync(bulk, COMPOSITION_TMP) {
        return undo(bulk, e);
    }
    if let Err(e) = bulk.rename(COMPOSITION_TMP, COMPOSITION) {
        return undo(bulk, e);
    }
    // The rename is made: whatever fails now cannot undo it.
    Ok(sync(bulk, COMPOSITION).is_err())
}

fn sync<B: Bulk>(bulk: &mut B, path: &[u8]) -> R<()> {
    let h = bulk.open(path, d::WRITE, 0)?;
    let s = bulk.fsync(h);
    let c = bulk.close(h);
    s.and(c)
}

/// The seconds of the Unix epoch of a time in nanoseconds of the clock of the data file service.
pub fn seconds(ns: i64) -> u64 {
    u64::try_from(ns / 1_000_000_000).unwrap_or(0)
}

/// Runs the order. A FREEZE and a raise make the directory of the new live layer first and read
/// the time from it (the clock the data file service stamps files with).
pub fn run<B: Bulk>(bulk: &mut B, order: &Order) -> Ended {
    let failed = |code| Ended {
        composition: order.composition,
        code,
        committed: false,
        sync_failed: false,
        read_only_failed: false,
    };
    let c = &order.composition;
    // The directory of a new live layer, undone when the commit fails.
    let mut new_dir = None;
    let next = match order.kind {
        Kind::Freeze(_) | Kind::Raise { .. } => {
            // The first call of a FREEZE: a description open for writing in the live layer is
            // BUSY. The loop refuses the opens for writing from the order on, so no writer comes
            // after this look. The deliberate break `break-layerd-freeze-writers` does not look.
            if matches!(order.kind, Kind::Freeze(_))
                && !cfg!(feature = "break-layerd-freeze-writers")
            {
                match bulk.writers(&layer_root(c.live().number)) {
                    Ok(0) => {}
                    Ok(_) => return failed(l::BUSY),
                    Err(_) => return failed(l::IO),
                }
            }
            let dir = layer_root(c.next);
            if bulk.mkdir(&dir, 0o755).is_err() {
                return failed(l::IO);
            }
            new_dir = Some(dir);
            let time = match bulk.stat(&dir) {
                Ok(s) => seconds(s.mtime),
                Err(e) => {
                    let _ = bulk.rmdir(&dir);
                    return failed(code_of(e));
                }
            };
            match order.kind {
                Kind::Freeze(note) => c.frozen(time, note),
                Kind::Raise { layer } => c.raised(layer, time),
                _ => None,
            }
        }
        Kind::Seal {
            layer,
            root,
            chain,
            bytes,
        } => c.sealed(layer, root, chain, bytes),
        Kind::Damaged { layer, damaged } => c.with_damaged(layer, damaged),
        Kind::As => Some(*c),
    };
    let Some(next) = next else {
        if let Some(dir) = new_dir {
            let _ = bulk.rmdir(&dir);
        }
        return failed(l::TOO_MANY);
    };
    let sync_failed = match write(bulk, &next) {
        Ok(s) => s,
        Err(e) => {
            if let Some(dir) = new_dir {
                let _ = bulk.rmdir(&dir);
            }
            return failed(code_of(e));
        }
    };
    // A layer that was live is frozen now: a description of one of its files changes nothing.
    let read_only_failed = matches!(order.kind, Kind::Freeze(_))
        && bulk.read_only(&layer_root(c.live().number)).is_err();
    Ended {
        composition: next,
        code: 0,
        committed: true,
        sync_failed,
        read_only_failed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{FakeBulk, FakeLower, FakeVolume};

    fn volume() -> FakeVolume {
        let mut v = FakeVolume::new();
        v.dir("/.layers", 0o700, 0).dir("/.layers/00", 0o755, 0);
        v.file("/.layers/COMPOSITION", 0o600, 0, b"old");
        v
    }

    fn text(v: &FakeVolume) -> std::vec::Vec<u8> {
        v.nodes[b"/.layers/COMPOSITION".as_slice()].data.clone()
    }

    #[test]
    fn a_freeze_makes_the_directory_and_the_new_composition() {
        let mut v = volume();
        let mut lower = FakeLower::new();
        let mut bulk = FakeBulk::new(&mut v, &mut lower);
        let order = Order {
            composition: Composition::first(),
            kind: Kind::Freeze(Note::NONE),
        };
        let ended = run(&mut bulk, &order);
        assert!(ended.committed && ended.code == 0);
        assert_eq!(ended.composition.live().number, 1);
        assert_eq!(Composition::parse(&text(&v)), Ok(ended.composition));
        assert!(v.nodes.contains_key(b"/.layers/01".as_slice()));
        assert!(!v.nodes.contains_key(b"/.layers/COMPOSITION.tmp".as_slice()));
    }

    #[test]
    fn a_write_that_fails_leaves_the_old_composition_and_no_temporary_file() {
        for call in ["write", "close", "rename"] {
            let mut v = volume();
            let mut lower = FakeLower::new();
            let mut bulk = FakeBulk::new(&mut v, &mut lower);
            bulk.fail = Some((call, Status::Unknown(d::NO_SPACE)));
            let order = Order {
                composition: Composition::first(),
                kind: Kind::Freeze(Note::NONE),
            };
            let ended = run(&mut bulk, &order);
            assert!(!ended.committed, "{call}");
            assert_eq!(ended.code, l::NO_SPACE, "{call}");
            assert_eq!(text(&v), b"old", "{call}");
            assert!(!v.nodes.contains_key(b"/.layers/COMPOSITION.tmp".as_slice()));
            assert!(!v.nodes.contains_key(b"/.layers/01".as_slice()), "{call}");
        }
    }

    #[test]
    fn a_seal_a_flag_and_a_raise_write_the_layers_they_change() {
        let frozen = Composition::first().frozen(5, Note::NONE).unwrap();
        let mut v = volume();
        v.dir("/.layers/01", 0o755, 0);
        let mut lower = FakeLower::new();
        let mut bulk = FakeBulk::new(&mut v, &mut lower);
        let sealed = run(
            &mut bulk,
            &Order {
                composition: frozen,
                kind: Kind::Seal {
                    layer: 0,
                    root: [1; 32],
                    chain: [1; 32],
                    bytes: 99,
                },
            },
        );
        assert!(sealed.committed);
        let l0 = *sealed.composition.layer(0).unwrap();
        assert!(l0.sealed && l0.bytes == 99 && l0.root == Some([1; 32]));
        let bad = run(
            &mut bulk,
            &Order {
                composition: sealed.composition,
                kind: Kind::Damaged {
                    layer: 0,
                    damaged: true,
                },
            },
        );
        assert!(bad.composition.layer(0).unwrap().damaged);
        let raised = run(
            &mut bulk,
            &Order {
                composition: bad.composition,
                kind: Kind::Raise { layer: 0 },
            },
        );
        assert!(raised.committed, "{}", raised.code);
        let c = raised.composition;
        assert_eq!(c.live().number, 2);
        assert_eq!(c.live().parent, None);
        assert_eq!(
            c.layer(0).unwrap().state,
            crate::composition::State::Deferred
        );
        assert_eq!(
            c.layer(1).unwrap().state,
            crate::composition::State::Deferred
        );
        assert_eq!(Composition::parse(&text(&v)), Ok(c));
    }
}
