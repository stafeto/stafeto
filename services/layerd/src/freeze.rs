// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! FREEZE (the layered file system, step C5 part A): the live layer becomes a frozen layer and a
//! new, empty live layer stands on it. The job is the worker thread's: it makes the directory of the
//! new live layer, reads the time from that directory (the clock the data file service stamps files
//! with), writes COMPOSITION under a temporary name, syncs it and renames it over the old one.
//! The rename is the point of commit: a cut before it leaves the old composition and an empty
//! directory that no row names (the next start removes it), a cut after it leaves the new one.
//!
//! The loop decides first, under the lock of the changes (`Core::freeze_begin`): BUSY when a
//! description is open for writing in the live layer (WRITERS of the data file service), when a
//! copy up is in work, or when a change job runs. The loop switches the live layer in memory when
//! the worker reports the job (`Core::freeze_done`): no name of the index changes, since the names
//! of the layer that was live keep its number and the layer is frozen now.

use crate::composition::{Composition, Note};
use crate::names::{COMPOSITION, COMPOSITION_TMP, layer_root};
use crate::volume::Bulk;
use proto_data as d;
use proto_layer as l;
use proto_wire::Status;

/// What the worker needs: the composition as the loop has it, and the note.
#[derive(Clone, Copy)]
pub struct Order {
    pub composition: Composition,
    pub note: Note,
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

/// What a CANCEL gets when it comes: the worker has not taken the order (`withdrawn`: nothing is
/// done), has ended it (the result), or has it still (the answer comes when it ends).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cancel {
    Cancelled,
    Ready((u8, u8)),
    /// The job failed before its commit: nothing was done.
    Failed(u32),
    Later,
}

pub fn cancel_now(withdrawn: bool, ended: Option<Result<(u8, u8), u32>>) -> Cancel {
    match (withdrawn, ended) {
        (_, Some(Ok(done))) => Cancel::Ready(done),
        (_, Some(Err(code))) => Cancel::Failed(code),
        (true, None) => Cancel::Cancelled,
        (false, None) => Cancel::Later,
    }
}

/// The answer to a CANCEL that waited for the end of the job: READY with what is done, or
/// CANCELLED when the job failed before its commit.
pub fn cancel_later(result: Result<(u8, u8), u32>) -> Cancel {
    match result {
        Ok(done) => Cancel::Ready(done),
        Err(_) => Cancel::Cancelled,
    }
}

fn code_of(status: Status) -> u32 {
    match status {
        Status::Unknown(c) if c == d::NO_SPACE => l::NO_SPACE,
        _ => l::IO,
    }
}

/// The seconds of the Unix epoch of a time in nanoseconds of the clock of the data file service.
pub fn seconds(ns: i64) -> u64 {
    u64::try_from(ns / 1_000_000_000).unwrap_or(0)
}

/// Runs the job over `bulk`.
pub fn commit<B: Bulk>(bulk: &mut B, order: &Order) -> Ended {
    let failed = |code| Ended {
        composition: order.composition,
        code,
        committed: false,
        sync_failed: false,
        read_only_failed: false,
    };
    // The first call: a description open for writing in the live layer is BUSY. The loop refuses
    // the opens for writing from the order on (`Core::freeze_refuses`), so no writer comes after
    // this look. The deliberate break `break-layerd-freeze-writers` does not look.
    if !cfg!(feature = "break-layerd-freeze-writers") {
        let live = layer_root(order.composition.live().number);
        match bulk.writers(&live) {
            Ok(0) => {}
            Ok(_) => return failed(l::BUSY),
            Err(_) => return failed(l::IO),
        }
    }
    let dir = layer_root(order.composition.next);
    if bulk.mkdir(&dir, 0o755).is_err() {
        return failed(l::IO);
    }
    let undo = |bulk: &mut B, code: u32| {
        let _ = bulk.unlink(COMPOSITION_TMP);
        let _ = bulk.rmdir(&dir);
        failed(code)
    };
    let time = match bulk.stat(&dir) {
        Ok(s) => seconds(s.mtime),
        Err(e) => return undo(bulk, code_of(e)),
    };
    let Some(next) = order.composition.frozen(time, order.note) else {
        return undo(bulk, l::TOO_MANY);
    };
    let mut text = [0u8; crate::composition::MAX_TEXT];
    let len = next.render(&mut text);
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
        return undo(bulk, code_of(e));
    }
    // The file is not durable until it is synced: its handle is opened again for the sync, so the
    // bytes and the directory made before it reach the volume before the rename.
    let synced = bulk.open(COMPOSITION_TMP, d::WRITE, 0).and_then(|h| {
        let s = bulk.fsync(h);
        let c = bulk.close(h);
        s.and(c)
    });
    if let Err(e) = synced {
        return undo(bulk, code_of(e));
    }
    if let Err(e) = bulk.rename(COMPOSITION_TMP, COMPOSITION) {
        return undo(bulk, code_of(e));
    }
    // The rename is made: whatever fails now cannot undo it. The sync of the new file makes the
    // rename durable before the reply; its failure is told in `sync_failed` (the loop prints it).
    // The layer that was live is frozen: a description of one of its files changes nothing now.
    let read_only_failed = bulk
        .read_only(&layer_root(order.composition.live().number))
        .is_err();
    let sync_failed = bulk
        .open(COMPOSITION, d::WRITE, 0)
        .and_then(|h| {
            let s = bulk.fsync(h);
            let c = bulk.close(h);
            s.and(c)
        })
        .is_err();
    Ended {
        composition: next,
        code: 0,
        committed: true,
        sync_failed,
        read_only_failed,
    }
}
