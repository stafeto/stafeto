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
    /// The layer `layer` is sealed with its root and bytes; its chain id is worked out here, over
    /// the chain id of its parent.
    Seal {
        layer: u8,
        root: [u8; 32],
        bytes: u64,
    },
    /// The layer is marked damaged or healthy.
    Damaged { layer: u8, damaged: bool },
    /// The manifest of the layer did not match: it and the layers above go to the deferred ones.
    Raise { layer: u8 },
    /// The counter of the numbers of the files is raised to `limit` (a change job asked for a new
    /// block of numbers).
    Ino { limit: u64 },
    /// A ROLLBACK: the main stack becomes the target and its ancestors; a live layer that holds
    /// names is kept as a deferred layer, an empty one is dropped (the helper looks at the
    /// directory of the layer).
    Rollback { target: u8 },
    /// The first commit of a REMOVE: the layers of the mask are `removing`.
    Remove { mask: u128 },
    /// The second commit of a REMOVE: the line of the layer, whose files are gone, is dropped.
    Dropped { layer: u8 },
    /// The first commit of a SQUASH of the layers from `from` to `to`: the list of the moves
    /// `work/qtmp` is named for the new layer, and the new layer in the state `squash` stands on
    /// `to`; its note holds the number `from`.
    SquashBegin { to: u8, from: u8 },
    /// The second commit of a SQUASH: the layers of the mask are `removing`, the new layer stands
    /// in their place, sealed with the root and the bytes.
    SquashEnd {
        mask: u128,
        root: [u8; 32],
        bytes: u64,
    },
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
        Status::Unknown(c) if c == l::BAD_RANGE => l::BAD_RANGE,
        // The data service walks its volume and did nothing: the write is sent again.
        Status::Unknown(c) if c == d::WALKING => l::WALKING,
        _ => l::IO,
    }
}

/// Writes `composition` as the COMPOSITION of the volume; `Ok(sync_failed)` once the rename was
/// made. A failure before the rename leaves no temporary file.
pub fn write<B: Bulk>(bulk: &mut B, composition: &Composition, cut: bool) -> R<bool> {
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
    if cut && crate::cut::armed(crate::cut::COMMIT_WRITTEN) {
        bulk.cut(crate::cut::COMMIT_WRITTEN);
    }
    if let Err(e) = bulk.rename(COMPOSITION_TMP, COMPOSITION) {
        return undo(bulk, e);
    }
    if cut && crate::cut::armed(crate::cut::COMMIT_RENAMED) {
        bulk.cut(crate::cut::COMMIT_RENAMED);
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

/// The number the next layer takes: from `c.next` on, the first that no line of the composition
/// holds and that has nothing on the volume (`/.layers/NN`, `NN.MANIFEST`, `NN.INODES`); three
/// calls for each number looked at. `None` when every number is used.
pub fn pick_number<B: Bulk>(bulk: &mut B, c: &Composition) -> R<Option<u8>> {
    let mut n = c.next % 100;
    for _ in 0..100 {
        if !c.taken(n) {
            let mut free = true;
            for path in [
                &layer_root(n)[..],
                &crate::seal::manifest_path(n)[..],
                &crate::seal::inodes_path(n)[..],
            ] {
                match bulk.stat(path) {
                    Ok(_) => {
                        free = false;
                        break;
                    }
                    Err(Status::Unknown(d::NO_ENTRY)) => {}
                    Err(e) => return Err(e),
                }
            }
            if free {
                return Ok(Some(n));
            }
        }
        n = (n + 1) % 100;
    }
    Ok(None)
}

/// Whether the directory of the live layer holds a name (a file, a directory or a mark).
fn live_has_names<B: Bulk>(bulk: &mut B, live: u8) -> R<bool> {
    let h = bulk.open(&layer_root(live), d::READ | d::DIRECTORY, 0)?;
    let mut batch = [0u8; crate::volume::BATCH_BYTES];
    let mut found = false;
    let read = (|| {
        loop {
            let (len, more) = bulk.read_dir_attr(h, &mut batch)?;
            let mut at = 0;
            while at < len {
                let (e, next) = d::dir_attr_entry(&batch[..len], at).ok_or(Status::BadSize)?;
                at = next;
                if e.name != b"." && e.name != b".." {
                    found = true;
                    return Ok(());
                }
            }
            if !more {
                return Ok(());
            }
        }
    })();
    let closed = bulk.close(h);
    read.and(closed)?;
    Ok(found)
}

/// The pauses before WRITERS is asked again, in milliseconds, 126 in all. The hold of new jobs ends
/// with the job in flight, which is often an open for writing, and this thread runs above the programs:
/// the program that was just answered has not closed its file yet (stafeto#1404). No open for writing
/// is asked from the order on, so a description that is gone stays gone.
pub const WRITERS_PAUSES_MS: [u64; 6] = [2, 4, 8, 16, 32, 64];

/// The descriptions open for writing under `root` that stay: asked again after each pause while
/// there are any.
fn writers_left<B: Bulk>(bulk: &mut B, root: &[u8]) -> R<u32> {
    let mut left = bulk.writers(root)?;
    // The deliberate break: the commit holds the lock 2.5 s longer (`cargo xtask layer-load breaks`).
    if cfg!(feature = "break-layerd-commit-long") {
        bulk.pause(2_500);
    }
    for ms in WRITERS_PAUSES_MS {
        // The deliberate break: a short write that has not closed yet refuses the order.
        if left == 0 || cfg!(feature = "break-layerd-writers-at-once") {
            break;
        }
        bulk.pause(ms);
        left = bulk.writers(root)?;
    }
    Ok(left)
}

/// Runs the order. A FREEZE, a raise, a ROLLBACK and the first commit of a SQUASH make the
/// directory of a new layer first and read the time from it (the clock the data file service
/// stamps files with).
pub fn run<B: Bulk>(bulk: &mut B, order: &Order) -> Ended {
    let failed = |code| Ended {
        composition: order.composition,
        code,
        committed: false,
        sync_failed: false,
        read_only_failed: false,
    };
    let mut c = order.composition;
    // The directory of a new layer, undone when the commit fails.
    let mut new_dir = None;
    // The layers READ_ONLY is sent for after the commit.
    let mut freezes = None;
    // The directory of a live layer that was empty, removed after the commit.
    let mut dropped = None;
    // The layer whose list of moves is no more use after the commit.
    let makes_dir = matches!(
        order.kind,
        Kind::Freeze(_) | Kind::Raise { .. } | Kind::Rollback { .. } | Kind::SquashBegin { .. }
    );
    let next = if makes_dir {
        // The first call of a FREEZE or ROLLBACK: a description open for writing in the live layer
        // is WRITERS. The loop refuses the opens for writing from the order on, so no writer comes
        // after this look. The deliberate break `break-layerd-freeze-writers` does not look.
        if matches!(order.kind, Kind::Freeze(_) | Kind::Rollback { .. })
            && !cfg!(feature = "break-layerd-freeze-writers")
        {
            match writers_left(bulk, &layer_root(c.live().number)) {
                Ok(0) => {}
                Ok(_) => return failed(l::WRITERS),
                Err(_) => return failed(l::IO),
            }
        }
        let number = match pick_number(bulk, &c) {
            Ok(Some(n)) => n,
            Ok(None) => return failed(l::TOO_MANY),
            Err(e) => return failed(code_of(e)),
        };
        c = c.with_next(number);
        let dir = layer_root(number);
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
            Kind::Freeze(note) => {
                freezes = Some(c.live().number);
                c.frozen(time, note)
            }
            Kind::Raise { layer } => c.raised(layer, time),
            Kind::Rollback { target } => {
                let live = c.live().number;
                // The deliberate break `break-layerd-rollback-drop-live` drops it always.
                let freeze_live = match live_has_names(bulk, live) {
                    Ok(has) => has && !cfg!(feature = "break-layerd-rollback-drop-live"),
                    Err(e) => {
                        if let Some(dir) = new_dir {
                            let _ = bulk.rmdir(&dir);
                        }
                        return failed(code_of(e));
                    }
                };
                if freeze_live && c.held() >= crate::composition::MAX_LAYERS {
                    if let Some(dir) = new_dir {
                        let _ = bulk.rmdir(&dir);
                    }
                    return failed(l::TOO_MANY);
                }
                if freeze_live {
                    freezes = Some(live);
                } else {
                    dropped = Some(live);
                }
                c.rolled_back(target, freeze_live, time)
            }
            Kind::SquashBegin { to, from } => {
                // The list takes the name of the layer before the commit: a cut between the two
                // leaves a list no line names, which the start removes with `work/`.
                if bulk
                    .rename(crate::squash::QTMP, &crate::squash::q_path(number))
                    .is_err()
                {
                    let _ = bulk.rmdir(&dir);
                    return failed(l::IO);
                }
                c.squash_begun(to, time).map(|mut x| {
                    x.set_note(number, Note::new(&[from]).unwrap_or(Note::NONE));
                    x
                })
            }
            _ => None,
        }
    } else {
        match order.kind {
            Kind::Seal { layer, root, bytes } => {
                let Some(chain) = c.chain_over(layer, &root) else {
                    return failed(l::INVALID);
                };
                c.sealed(layer, root, chain, bytes)
            }
            Kind::Damaged { layer, damaged } => c.with_damaged(layer, damaged),
            Kind::Ino { limit } => {
                let mut x = c;
                x.ino = limit;
                Some(x)
            }
            Kind::Remove { mask } => Some(c.removing(mask)),
            Kind::Dropped { layer } => Some(c.without(layer)),
            Kind::SquashEnd { mask, root, bytes } => {
                freezes = c.squash_target().map(|t| t.number);
                c.squashed(mask, root, bytes)
            }
            _ => None,
        }
    };
    let Some(next) = next else {
        if let Some(dir) = new_dir {
            let _ = bulk.rmdir(&dir);
        }
        return failed(l::TOO_MANY);
    };
    // The commits that start an operation have cut points: the others (a seal, a flag, a block of
    // numbers, the end of a removal or of a SQUASH) are written in steps nobody cuts.
    let cut = matches!(
        order.kind,
        Kind::Freeze(_) | Kind::Rollback { .. } | Kind::Remove { .. } | Kind::SquashBegin { .. }
    );
    let sync_failed = match write(bulk, &next, cut) {
        Ok(s) => s,
        Err(e) => {
            if let Some(dir) = new_dir {
                let _ = bulk.rmdir(&dir);
            }
            return failed(code_of(e));
        }
    };
    // A cut between the drops of the lines of a removal: the volume has one of the lines gone and
    // another still `removing`.
    if matches!(order.kind, Kind::Dropped { .. })
        && crate::cut::armed(crate::cut::REMOVE_BETWEEN)
        && next
            .layers()
            .iter()
            .any(|l| l.state == crate::composition::State::Removing)
    {
        bulk.cut(crate::cut::REMOVE_BETWEEN);
    }
    // A layer that was live, or the layer a SQUASH made, is frozen now: a description of one of
    // its files changes nothing.
    let read_only_failed = freezes.is_some_and(|n| bulk.read_only(&layer_root(n)).is_err());
    // The live layer of a ROLLBACK that held no names is gone from the composition; its directory
    // goes if it is empty (a start removes an empty directory that no line names).
    if let Some(n) = dropped {
        let _ = bulk.rmdir(&layer_root(n));
    }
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
    fn a_seal_works_the_chain_id_out_over_the_parent_and_is_refused_while_the_parent_has_none() {
        let two = Composition::first()
            .frozen(5, Note::NONE)
            .unwrap()
            .frozen(6, Note::NONE)
            .unwrap();
        let mut v = volume();
        let mut lower = FakeLower::new();
        let mut bulk = FakeBulk::new(&mut v, &mut lower);
        let order = |composition, layer: u8| Order {
            composition,
            kind: Kind::Seal {
                layer,
                root: [layer + 1; 32],
                bytes: 9,
            },
        };
        let early = run(&mut bulk, &order(two, 1));
        assert!(!early.committed);
        assert_eq!(early.code, l::INVALID);
        let bottom = run(&mut bulk, &order(two, 0));
        assert!(bottom.committed && bottom.code == 0);
        let above = run(&mut bulk, &order(bottom.composition, 1));
        assert!(above.committed && above.code == 0);
        assert_eq!(
            above.composition.layer(1).unwrap().chain,
            Some(crate::manifest::chain(Some(&[1; 32]), &[2; 32]))
        );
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
                    bytes: 99,
                },
            },
        );
        assert!(sealed.committed);
        let l0 = *sealed.composition.layer(0).unwrap();
        assert!(l0.sealed && l0.bytes == 99 && l0.root == Some([1; 32]));
        // The layer at the bottom has its root for chain id.
        assert_eq!(l0.chain, l0.root);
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

    /// Runs one order over a fake volume and keeps the composition of the volume.
    fn go(v: &mut FakeVolume, c: Composition, kind: Kind) -> Ended {
        let mut lower = FakeLower::new();
        let mut bulk = FakeBulk::new(v, &mut lower);
        run(
            &mut bulk,
            &Order {
                composition: c,
                kind,
            },
        )
    }

    /// A FREEZE over a description that closes after `closes_after` pauses, or never; the end of
    /// the order and the pauses it made.
    fn freeze_over_a_writer(closes_after: Option<usize>) -> (Ended, std::vec::Vec<u64>) {
        let mut v = volume();
        v.writers_forced = Some(1);
        let mut lower = FakeLower::new();
        let mut bulk = FakeBulk::new(&mut v, &mut lower);
        bulk.writers_close_after = closes_after;
        let ended = run(
            &mut bulk,
            &Order {
                composition: Composition::first(),
                kind: Kind::Freeze(Note::NONE),
            },
        );
        (ended, bulk.pauses)
    }

    #[test]
    fn a_freeze_waits_for_a_short_write_to_close() {
        let (ended, pauses) = freeze_over_a_writer(Some(2));
        assert!(ended.committed && ended.code == 0, "{}", ended.code);
        assert_eq!(pauses, [2, 4]);
    }

    #[test]
    fn a_freeze_beside_a_file_held_open_is_refused_after_126_ms() {
        let (ended, pauses) = freeze_over_a_writer(None);
        assert_eq!((ended.committed, ended.code), (false, l::WRITERS));
        assert_eq!(pauses, WRITERS_PAUSES_MS);
        assert_eq!(pauses.iter().sum::<u64>(), 126);
    }

    fn drop_layer(v: &mut FakeVolume, n: u8) {
        v.nodes.remove(layer_root(n).as_slice());
    }

    #[test]
    fn two_hundred_and_fifty_freezes_and_removals_reuse_the_numbers_after_99() {
        let mut v = volume();
        let mut c = Composition::first();
        let mut seen = std::collections::BTreeSet::from([0u8]);
        for i in 0..250 {
            let e = go(&mut v, c, Kind::Freeze(Note::NONE));
            assert!(e.committed, "freeze {i}: {}", e.code);
            c = e.composition;
            seen.insert(c.live().number);
            // The layer just frozen is deferred by a ROLLBACK to nothing: the oldest frozen layer
            // goes through REMOVE once the volume holds eight layers.
            if c.held() >= 8 {
                let oldest = c.layers()[0].number;
                // Rolled back over the oldest and removed with the ones that stand on it.
                let back = go(&mut v, c, Kind::Rollback { target: oldest });
                assert!(back.committed, "rollback {i}: {}", back.code);
                c = back.composition;
                let first_deferred = c
                    .layers()
                    .iter()
                    .find(|l| l.state == crate::composition::State::Deferred)
                    .map(|l| l.number);
                if let Some(d) = first_deferred {
                    let mask = c.removal(d).unwrap();
                    c = go(&mut v, c, Kind::Remove { mask }).composition;
                    for n in 0..100u8 {
                        if mask >> n & 1 != 0 {
                            c = go(&mut v, c, Kind::Dropped { layer: n }).composition;
                            drop_layer(&mut v, n);
                        }
                    }
                }
            }
            assert!(c.held() <= 16);
        }
        // Every number was used again and again.
        assert_eq!(seen.len(), 100);
        assert_eq!(Composition::parse(&text(&v)), Ok(c));
    }

    #[test]
    fn a_number_with_a_stray_inodes_file_is_skipped_and_the_numbers_wrap_from_99_to_00() {
        let mut v = volume();
        v.file("/.layers/01.INODES", 0o600, 0, b"");
        let e = go(&mut v, Composition::first(), Kind::Freeze(Note::NONE));
        // The layer 01 would have been the next: its INODES is on the volume, so 02 is taken.
        assert_eq!(e.composition.live().number, 2);
        assert_eq!(e.composition.next, 3);
        assert!(!v.nodes.contains_key(b"/.layers/01".as_slice()));
        // From 99: the new layer is 99 and the next number is 00, which the first layer holds, so
        // the number after the next freeze is 01 (skipped for its INODES) then 02 (a layer), 03.
        let mut c = e.composition.with_next(99);
        let e = go(&mut v, c, Kind::Freeze(Note::NONE));
        c = e.composition;
        assert_eq!(c.live().number, 99);
        assert_eq!(c.next, 0);
        let e = go(&mut v, c, Kind::Freeze(Note::NONE));
        assert_eq!(e.composition.live().number, 3);
    }

    #[test]
    fn a_volume_that_holds_every_number_is_too_many() {
        let mut v = volume();
        for n in 1..100 {
            v.file(&std::format!("/.layers/{n:02}.MANIFEST"), 0o600, 0, b"");
        }
        let e = go(&mut v, Composition::first(), Kind::Freeze(Note::NONE));
        assert!(!e.committed);
        assert_eq!(e.code, l::TOO_MANY);
    }

    #[test]
    fn a_rollback_with_names_in_the_live_layer_keeps_it_deferred_and_read_only() {
        let mut v = volume();
        let mut c = Composition::first();
        for _ in 0..2 {
            c = go(&mut v, c, Kind::Freeze(Note::NONE)).composition;
        }
        // The live layer 02 holds a name.
        v.file("/.layers/02/x", 0o644, 0, b"x");
        let e = go(&mut v, c, Kind::Rollback { target: 0 });
        assert!(e.committed);
        assert_eq!(e.composition.live().number, 3);
        assert_eq!(
            e.composition.layer(2).unwrap().state,
            crate::composition::State::Deferred
        );
        assert!(v.read_only.iter().any(|p| p == b"/.layers/02"));
        // With no names the live layer is dropped with its directory.
        let e = go(&mut v, e.composition, Kind::Rollback { target: 2 });
        assert!(e.committed && e.composition.layer(3).is_none());
        assert!(!v.nodes.contains_key(b"/.layers/03".as_slice()));
    }

    #[test]
    fn the_counter_is_written_by_the_helper() {
        let mut v = volume();
        let c = Composition::first();
        let e = go(&mut v, c, Kind::Ino { limit: 4097 });
        assert!(e.committed);
        assert_eq!(e.composition.ino, 4097);
        assert_eq!(Composition::parse(&text(&v)).unwrap().ino, 4097);
    }
}
