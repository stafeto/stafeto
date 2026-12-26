// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The wiring of the lifting of a holder (`lib/posix-sync/src/raising.rs`): the decisions are
//! tested there; these tests read the sources, since the calls of the kernel they guard cannot
//! run on the host.

use std::fs;
use std::path::Path;

fn text(path: &str) -> String {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    fs::read_to_string(repo.join(path)).unwrap()
}

fn body<'a>(source: &'a str, signature: &str) -> &'a str {
    let at = source
        .find(signature)
        .unwrap_or_else(|| panic!("no {signature}"));
    let rest = &source[at..];
    &rest[..rest.find("\n}\n").unwrap_or(rest.len())]
}

/// A thread that is made after the process lifted nothing would find the lock of a holder at its
/// own level: the creator tells the layer before the new thread exists.
#[test]
fn the_second_thread_is_announced_before_it_is_made() {
    let source = text("lib/posix-abi/src/relibc.rs");
    let create = body(&source, "pub unsafe fn create(");
    let told = create
        .find("posix_sync::second_thread()")
        .expect("create announces the thread");
    let made = create
        .find("sys::thread_create_on(")
        .expect("create makes the thread");
    assert!(told < made);
    // The only place of the layer that makes a thread of the process.
    assert_eq!(source.matches("sys::thread_create_on(").count(), 1);
}

/// The raising lock and the lock of a bucket ask `solo` before each call of the kernel, and the
/// sections' level changes wait only for a lifted thread.
#[test]
fn every_lift_of_a_holder_asks_whether_the_process_is_solo() {
    let sync = text("lib/posix-sync/src/lib.rs");
    let raise = body(&sync, "fn raise() -> bool");
    assert!(raise.contains("raising::lifts_at_enter("));
    let lower = body(&sync, "fn lower()");
    assert!(lower.contains("raising::lowers_at_leave("));
    let bucket = body(&sync, "fn lock(bucket: &'static Bucket)");
    assert!(bucket.contains("!raised(block) && !solo()"));
    let held = sync
        .find("impl Drop for Held<'_>")
        .expect("drop of a bucket");
    assert!(sync[held..held + 900].contains("!raised(block) && !solo()"));
    let sched = text("lib/posix-abi/src/sched.rs");
    assert!(body(&sched, "fn apply(").contains("posix_sync::settle_level(block"));
    let set = body(&sched, "pub fn thread_set(");
    let raised = set.find("posix_sync::raise_section()").expect("raised");
    assert!(raised < set.find("apply(block, native, tail)").expect("applies"));
    let restore = body(&sync, "fn restore_level(");
    assert!(restore.contains("raising::leave("));
    assert!(lower.contains("restore_level(block)"));
    assert!(sync[held..held + 900].contains("restore_level(block)"));
    let threads = text("lib/posix-abi/src/threads.rs");
    assert!(body(&threads, "pub(crate) fn move_to(").contains("posix_sync::settle_level(block"));
}
