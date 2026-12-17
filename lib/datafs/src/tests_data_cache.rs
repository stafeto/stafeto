// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The cache of file data blocks under littlefs (issue #951): a page read again costs no read of
//! the device, a block that was rewritten, truncated, appended to or given back and used again is
//! never answered from an old copy, and the cache changes nothing littlefs does.

use crate::fs::{CacheStats, DATA_CACHE_BLOCKS, Fs, Open, Storage, Whence};
use crate::mem::MemDevice;
use crate::tests::pattern;
use crate::{Device, Error};
use std::format;
use std::string::String;
use std::vec;
use std::vec::Vec;

const SECTORS: u64 = 4096;
const BLOCK: usize = 4096;

fn put<D: Device>(fs: &mut Fs<'_, D>, path: &str, data: &[u8]) {
    let f = fs
        .open(
            path.as_bytes(),
            Open::WRITE.with(Open::CREATE).with(Open::TRUNCATE),
        )
        .unwrap();
    let mut at = 0;
    while at < data.len() {
        at += fs.write(f, &data[at..(at + 3000).min(data.len())]).unwrap();
    }
    fs.sync(f).unwrap();
    fs.close(f).unwrap();
}

/// The whole file, read as a server reads a page: one open, reads of the size asked, one close.
fn get<D: Device>(fs: &mut Fs<'_, D>, path: &str, chunk: usize) -> Result<Vec<u8>, Error> {
    let f = fs.open(path.as_bytes(), Open::READ)?;
    let mut out = Vec::new();
    let mut buf = vec![0u8; chunk];
    loop {
        let n = fs.read(f, &mut buf)?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    fs.close(f)?;
    Ok(out)
}

fn fresh(sectors: u64) -> (MemDevice, std::boxed::Box<Storage>) {
    (MemDevice::new(sectors), Storage::boxed())
}

fn formatted<'a>(device: MemDevice, state: &'a mut Storage) -> Fs<'a, MemDevice> {
    let mut fs = Fs::new(device, state).unwrap();
    fs.format().unwrap();
    fs.mount().unwrap();
    fs
}

fn since(now: CacheStats, then: CacheStats) -> CacheStats {
    CacheStats {
        meta_hits: now.meta_hits - then.meta_hits,
        meta_loads: now.meta_loads - then.meta_loads,
        data_hits: now.data_hits - then.data_hits,
        data_loads: now.data_loads - then.data_loads,
        calls: now.calls - then.calls,
    }
}

#[test]
fn a_page_read_again_costs_no_device_read() {
    let (device, mut state) = fresh(SECTORS);
    let mut fs = formatted(device, &mut state);
    let page = pattern(4188, 7);
    fs.mkdir(b"/www").unwrap();
    put(&mut fs, "/www/page.html", &page);
    // A fresh open of the file each time, as a server without a table of descriptors does.
    assert_eq!(get(&mut fs, "/www/page.html", 4188).unwrap(), page);
    for _ in 0..2 {
        let reads = fs.device().reads;
        let then = fs.cache_stats();
        assert_eq!(get(&mut fs, "/www/page.html", 4188).unwrap(), page);
        assert_eq!(
            fs.device().reads,
            reads,
            "a page read again reads the device"
        );
        assert!(fs.cache_stats().data_hits - then.data_hits >= 2);
    }
    // One description kept open and read from offset 0 again, as nginx does with its open file cache.
    let f = fs.open(b"/www/page.html", Open::READ).unwrap();
    let mut buf = vec![0u8; 4188];
    for round in 0..4 {
        let reads = fs.device().reads;
        fs.seek(f, 0, Whence::Set).unwrap();
        assert_eq!(fs.read(f, &mut buf).unwrap(), 4188);
        assert_eq!(buf, page);
        if round > 0 {
            assert_eq!(
                fs.device().reads,
                reads,
                "round {round}: the device is read"
            );
        }
    }
    fs.close(f).unwrap();
}

/// A change to a file, applied to the volume and to the model.
#[derive(Clone, Copy, Debug)]
enum Change {
    /// A new open, 100 bytes over the middle.
    Middle,
    /// The same open that read the file: over the middle, then back to the start.
    SameOpen,
    /// An open for append, 700 bytes.
    Append,
    /// A truncation to the half and bytes written past it.
    Truncate,
    /// An open with O_TRUNC and a new content.
    OTrunc,
}

fn change<D: Device>(fs: &mut Fs<'_, D>, path: &str, model: &mut Vec<u8>, how: Change) {
    let fresh_bytes = pattern(100, 0x55);
    match how {
        Change::Middle => {
            let f = fs.open(path.as_bytes(), Open::READ_WRITE).unwrap();
            let at = model.len() / 2;
            fs.seek(f, at as i32, Whence::Set).unwrap();
            let n = fresh_bytes.len().min(model.len() - at);
            fs.write(f, &fresh_bytes[..n]).unwrap();
            model[at..at + n].copy_from_slice(&fresh_bytes[..n]);
            fs.sync(f).unwrap();
            fs.close(f).unwrap();
        }
        Change::SameOpen => {
            let f = fs.open(path.as_bytes(), Open::READ_WRITE).unwrap();
            let mut all = vec![0u8; model.len()];
            assert_eq!(fs.read(f, &mut all).unwrap(), model.len());
            assert_eq!(&all, model);
            let at = model.len() / 2;
            fs.seek(f, at as i32, Whence::Set).unwrap();
            let n = fresh_bytes.len().min(model.len() - at);
            fs.write(f, &fresh_bytes[..n]).unwrap();
            model[at..at + n].copy_from_slice(&fresh_bytes[..n]);
            fs.seek(f, 0, Whence::Set).unwrap();
            let mut back = vec![0u8; model.len()];
            assert_eq!(fs.read(f, &mut back).unwrap(), model.len());
            assert_eq!(&back, model, "read back through the description that wrote");
            fs.sync(f).unwrap();
            fs.close(f).unwrap();
        }
        Change::Append => {
            let f = fs
                .open(path.as_bytes(), Open::WRITE.with(Open::APPEND))
                .unwrap();
            let more = pattern(700, 0x66);
            fs.write(f, &more).unwrap();
            model.extend_from_slice(&more);
            fs.sync(f).unwrap();
            fs.close(f).unwrap();
        }
        Change::Truncate => {
            let f = fs.open(path.as_bytes(), Open::READ_WRITE).unwrap();
            let half = model.len() / 2;
            fs.truncate(f, half as u32).unwrap();
            model.truncate(half);
            fs.seek(f, 0, Whence::End).unwrap();
            let more = pattern(2500, 0x77);
            fs.write(f, &more).unwrap();
            model.extend_from_slice(&more);
            fs.sync(f).unwrap();
            fs.close(f).unwrap();
        }
        Change::OTrunc => {
            let new = pattern(model.len().max(1), 0x88);
            put(fs, path, &new);
            *model = new;
        }
    }
}

/// A block that was rewritten is never answered from the copy: for files of 1 byte, 2 blocks, 64 KiB
/// (the largest the cache takes in) and 17 blocks (past it), with the wayposts of the reads on and
/// off, and each of the changes. `break-datafs-data-cache-stale` fails this test.
#[test]
fn a_rewritten_block_is_never_served_stale() {
    for size in [1usize, 4188, 65536, 17 * BLOCK] {
        for hints in [16u32, 0] {
            for how in [
                Change::Middle,
                Change::SameOpen,
                Change::Append,
                Change::Truncate,
                Change::OTrunc,
            ] {
                let (device, mut state) = fresh(8 * 128);
                let mut fs = formatted(device, &mut state);
                fs.set_ctz_hints(hints);
                fs.unmount().unwrap();
                fs.mount().unwrap();
                let mut model = pattern(size, 3);
                put(&mut fs, "/f", &model);
                for chunk in [4188, 100] {
                    assert_eq!(get(&mut fs, "/f", chunk).unwrap(), model);
                }
                change(&mut fs, "/f", &mut model, how);
                for chunk in [4188, 100] {
                    assert_eq!(
                        get(&mut fs, "/f", chunk).unwrap(),
                        model,
                        "size {size}, hints {hints}, {how:?}, reads of {chunk}"
                    );
                }
                // The change is on the medium too: a read after a mount that empties the cache.
                fs.unmount().unwrap();
                fs.mount().unwrap();
                assert_eq!(get(&mut fs, "/f", 4188).unwrap(), model);
                // The blocks it held go back and are handed out again to files read at once.
                for round in 0..6u8 {
                    let path = format!("/g{}", round % 2);
                    let other = format!("/g{}", 1 - round % 2);
                    let new = pattern(size, 0x90 + round);
                    put(&mut fs, &path, &new);
                    assert_eq!(get(&mut fs, &path, 4188).unwrap(), new, "{path} {how:?}");
                    assert_eq!(get(&mut fs, &path, 4188).unwrap(), new, "{path} {how:?}");
                    let _ = fs.remove(other.as_bytes());
                    if round == 1 {
                        fs.remove(b"/f").unwrap();
                    }
                    fs.walk().unwrap();
                }
            }
        }
    }
}

/// The change `how` on a volume of 48 blocks whose free blocks are all ones the cache holds: files
/// were written to fill it, read (so cached) and removed, so the blocks the change writes are the
/// blocks the cache holds with other bytes. The read right after the change (before any mount or
/// reuse) is the file as changed, for every size and both settings of the wayposts.
fn a_change_reads_new_on_a_volume_of_cached_free_blocks(how: Change) {
    for size in [1usize, 4188, 65536, 17 * BLOCK] {
        for hints in [16u32, 0] {
            let (device, mut state) = fresh(8 * 48);
            let mut fs = formatted(device, &mut state);
            fs.set_ctz_hints(hints);
            let mut model = pattern(size, 3);
            put(&mut fs, "/f", &model);
            for chunk in [4188, 100] {
                assert_eq!(get(&mut fs, "/f", chunk).unwrap(), model);
            }
            // Fill the rest of the volume with files read at once, then give them all back.
            let mut junk = Vec::new();
            for i in 0..40u8 {
                let path = format!("/j{i}");
                let data = pattern(3 * 4000 + usize::from(i), 0xa0 + i);
                let f = fs.open(
                    path.as_bytes(),
                    Open::WRITE.with(Open::CREATE).with(Open::TRUNCATE),
                );
                let ok = f.is_ok_and(|f| {
                    let wrote = fs.write(f, &data).and_then(|_| fs.sync(f));
                    wrote.is_ok() & fs.close(f).is_ok()
                });
                if !ok {
                    let _ = fs.remove(path.as_bytes());
                    break;
                }
                for _ in 0..2 {
                    assert_eq!(get(&mut fs, &path, 4096).unwrap(), data);
                }
                junk.push(path);
            }
            assert!(
                junk.len() >= 4,
                "size {size}: only {} files fit",
                junk.len()
            );
            for path in &junk {
                fs.remove(path.as_bytes()).unwrap();
            }
            change(&mut fs, "/f", &mut model, how);
            for chunk in [4188, 100] {
                assert_eq!(
                    get(&mut fs, "/f", chunk).unwrap(),
                    model,
                    "size {size}, hints {hints}, {how:?}, reads of {chunk}"
                );
            }
        }
    }
}

/// `break-datafs-data-cache-stale` fails each of the five on its own.
#[test]
fn a_middle_rewrite_reads_new_over_cached_free_blocks() {
    a_change_reads_new_on_a_volume_of_cached_free_blocks(Change::Middle);
}

#[test]
fn a_rewrite_in_the_open_that_read_reads_new_over_cached_free_blocks() {
    a_change_reads_new_on_a_volume_of_cached_free_blocks(Change::SameOpen);
}

#[test]
fn an_append_reads_new_over_cached_free_blocks() {
    a_change_reads_new_on_a_volume_of_cached_free_blocks(Change::Append);
}

#[test]
fn a_truncation_reads_new_over_cached_free_blocks() {
    a_change_reads_new_on_a_volume_of_cached_free_blocks(Change::Truncate);
}

#[test]
fn an_open_with_truncate_reads_new_over_cached_free_blocks() {
    a_change_reads_new_on_a_volume_of_cached_free_blocks(Change::OTrunc);
}

/// A file whose blocks the cache holds is removed, the volume is filled until the blocks are handed
/// out again, and everything reads as it was written.
#[test]
fn a_freed_block_used_again_is_read_new() {
    let (device, mut state) = fresh(8 * 64);
    let mut fs = formatted(device, &mut state);
    let hot = pattern(8 * 4000, 1);
    put(&mut fs, "/hot", &hot);
    for _ in 0..2 {
        assert_eq!(get(&mut fs, "/hot", 4096).unwrap(), hot);
    }
    fs.remove(b"/hot").unwrap();
    let mut model: Vec<(String, Vec<u8>)> = Vec::new();
    for round in 0..3u8 {
        // Fill until the volume says no space; each file is read back at once.
        let mut i = 0;
        loop {
            let path = format!("/r{round}f{i}");
            let data = pattern(3 * 4000 + usize::from(i as u8) * 13, round * 16 + i as u8);
            let f = fs.open(
                path.as_bytes(),
                Open::WRITE.with(Open::CREATE).with(Open::TRUNCATE),
            );
            let ok = match f {
                Ok(f) => {
                    let wrote = fs.write(f, &data).and_then(|_| fs.sync(f));
                    let closed = fs.close(f);
                    wrote.is_ok() && closed.is_ok()
                }
                Err(_) => false,
            };
            if !ok {
                let _ = fs.remove(path.as_bytes());
                break;
            }
            assert_eq!(get(&mut fs, &path, 4096).unwrap(), data, "{path} at once");
            model.push((path, data));
            i += 1;
        }
        assert!(i > 4, "round {round}: only {i} files fit");
        for (path, data) in &model {
            assert_eq!(&get(&mut fs, path, 1500).unwrap(), data, "{path}");
        }
        // The listing of the root names what the model has.
        let dir = fs.opendir(b"/").unwrap();
        let mut names = Vec::new();
        while let Some(e) = fs.readdir(dir).unwrap() {
            let n = String::from_utf8(e.name().to_vec()).unwrap();
            if n != "." && n != ".." {
                names.push(format!("/{n}"));
            }
        }
        fs.closedir(dir).unwrap();
        names.sort();
        let mut want: Vec<String> = model.iter().map(|(p, _)| p.clone()).collect();
        want.sort();
        assert_eq!(names, want);
        // Give half of them back for the next round.
        let keep = model.len() / 2;
        for (path, _) in model.drain(keep..) {
            fs.remove(path.as_bytes()).unwrap();
        }
    }
}

/// A `Storage` that served one medium is set up over another whose blocks have the same numbers:
/// every read is the new medium's.
#[test]
fn a_setup_over_a_used_storage_forgets_both_shares() {
    let make = |salt: u8| {
        let mut state = Storage::boxed();
        let mut fs = formatted(MemDevice::new(SECTORS), &mut state);
        fs.mkdir(b"/d").unwrap();
        for i in 0..6u8 {
            put(
                &mut fs,
                &format!("/d/f{i}"),
                &pattern(4188 + usize::from(i) * 900, salt + i),
            );
        }
        fs.unmount().unwrap();
        fs.into_device()
    };
    let (a, b) = (make(1), make(100));
    let mut state = Storage::boxed();
    let mut fs = Fs::new(a, &mut state).unwrap();
    fs.mount().unwrap();
    for i in 0..6u8 {
        let want = pattern(4188 + usize::from(i) * 900, 1 + i);
        assert_eq!(get(&mut fs, &format!("/d/f{i}"), 4188).unwrap(), want);
        assert_eq!(get(&mut fs, &format!("/d/f{i}"), 4188).unwrap(), want);
    }
    assert!(fs.cache_stats().data_hits > 0 && fs.cache_stats().meta_hits > 0);
    let held = fs.cache_held();
    assert!(
        held.0 > 0 && held.1 > 0,
        "the caches hold nothing before the setup"
    );
    fs.unmount().unwrap();
    drop(fs.into_device());
    // The same memory over the other medium, whose blocks have the same numbers.
    let mut fs = Fs::new(b, &mut state).unwrap();
    assert_eq!(
        fs.cache_held(),
        (0, 0),
        "the setup leaves blocks of the old medium in the caches"
    );
    assert_eq!(
        fs.cache_stats(),
        CacheStats::default(),
        "the counters start again"
    );
    fs.mount().unwrap();
    for i in 0..6u8 {
        let want = pattern(4188 + usize::from(i) * 900, 100 + i);
        assert_eq!(
            get(&mut fs, &format!("/d/f{i}"), 4188).unwrap(),
            want,
            "f{i}"
        );
    }
}

/// A file of 4 MiB read through takes nothing into the cache, so the hot page and the walks of the
/// paths stay in it.
#[test]
fn a_big_read_leaves_the_hot_page_and_the_paths() {
    let (device, mut state) = fresh(16384);
    let mut fs = formatted(device, &mut state);
    let page = pattern(4188, 9);
    let deep = "/a/b/c/d/e/f";
    let mut path = String::new();
    for part in ["a", "b", "c", "d", "e", "f"] {
        path.push('/');
        path.push_str(part);
        fs.mkdir(path.as_bytes()).unwrap();
    }
    put(&mut fs, &format!("{deep}/page"), &page);
    let big = pattern(4 << 20, 5);
    put(&mut fs, "/big", &big);
    // Warm: the page, the stat of the deep path.
    for _ in 0..2 {
        assert_eq!(get(&mut fs, &format!("{deep}/page"), 4188).unwrap(), page);
    }
    fs.stat(deep.as_bytes()).unwrap();
    let then = fs.cache_stats();
    assert_eq!(get(&mut fs, "/big", 64 * 1024).unwrap(), big);
    let big_reads = since(fs.cache_stats(), then);
    assert_eq!(
        big_reads.data_loads, 0,
        "a big file puts blocks in the cache"
    );
    assert_eq!(big_reads.data_hits, 0);
    let reads = fs.device().reads;
    assert_eq!(get(&mut fs, &format!("{deep}/page"), 4188).unwrap(), page);
    fs.stat(deep.as_bytes()).unwrap();
    assert_eq!(
        fs.device().reads,
        reads,
        "the hot page or the path left the cache"
    );
}

/// A workload of reads, preads, writes, truncations and a walk: the calls littlefs makes to its
/// device are the same with the cache of data and without it, the reads that reach the device are
/// fewer or as many.
fn workload(data_cache: bool) -> (CacheStats, u64, u64) {
    let (device, mut state) = fresh(SECTORS);
    let mut fs = formatted(device, &mut state);
    fs.set_data_cache(data_cache);
    fs.mkdir(b"/d").unwrap();
    for i in 0..8u8 {
        put(
            &mut fs,
            &format!("/d/f{i}"),
            &pattern(2000 + usize::from(i) * 5000, i),
        );
    }
    // Files read twice until the data share has taken in more blocks than it has slots.
    fs.mkdir(b"/fill").unwrap();
    for i in 0..60u8 {
        let path = format!("/fill/n{i}");
        let data = pattern(5 * 4000, 0x30 + i);
        put(&mut fs, &path, &data);
        for _ in 0..2 {
            assert_eq!(get(&mut fs, &path, 4096).unwrap(), data);
        }
    }
    let mut buf = vec![0u8; 3000];
    for round in 0..3u8 {
        for i in 0..8u8 {
            let path = format!("/d/f{i}");
            let want = pattern(2000 + usize::from(i) * 5000, i);
            if round == 0 {
                assert_eq!(get(&mut fs, &path, 4096).unwrap(), want);
            }
            let f = fs.open(path.as_bytes(), Open::READ).unwrap();
            for at in [0usize, 1000, 4096, 5000] {
                if at < want.len() {
                    fs.seek(f, at as i32, Whence::Set).unwrap();
                    let n = fs.read(f, &mut buf).unwrap();
                    assert_eq!(&buf[..n], &want[at..at + n]);
                }
            }
            fs.close(f).unwrap();
        }
        // A write and a truncation between the rounds.
        let f = fs.open(b"/d/f3", Open::READ_WRITE).unwrap();
        fs.seek(f, 100, Whence::Set).unwrap();
        fs.write(f, &[round; 50]).unwrap();
        fs.sync(f).unwrap();
        fs.close(f).unwrap();
        let f = fs.open(b"/d/f7", Open::READ_WRITE).unwrap();
        fs.truncate(f, 30_000 - 1000 * u32::from(round)).unwrap();
        fs.sync(f).unwrap();
        fs.close(f).unwrap();
        put(&mut fs, "/d/f3", &pattern(2000 + 3 * 5000, 3));
        put(&mut fs, "/d/f7", &pattern(2000 + 7 * 5000, 7));
    }
    let before = fs.device().reads;
    fs.walk_begin();
    fs.walk_steps_to_the_end().unwrap();
    let walk_reads = fs.device().reads - before;
    let stats = fs.cache_stats();
    let total = fs.device().reads;
    (stats, total, walk_reads)
}

#[test]
fn the_calls_of_littlefs_are_the_same_with_the_data_share_and_without() {
    let (on, on_reads, _) = workload(true);
    let (off, off_reads, _) = workload(false);
    assert_eq!(on.calls, off.calls, "the calls of littlefs differ");
    assert_eq!(off.data_hits, 0);
    assert!(on.data_hits > 0);
    assert!(
        on_reads < off_reads,
        "with the share {on_reads} device reads, without {off_reads}"
    );
}

/// A step of the walk reads the blocks it would read with no data cache: the walk does not see the
/// share, even when it is full.
#[test]
fn a_walk_step_reads_the_same_blocks_with_a_full_data_share() {
    let (stats, _, with_share) = workload(true);
    let (_, _, without) = workload(false);
    assert!(
        stats.data_loads as usize > DATA_CACHE_BLOCKS,
        "the share took in {} blocks of its {DATA_CACHE_BLOCKS}",
        stats.data_loads
    );
    assert_eq!(
        with_share, without,
        "the walk read a different number of blocks"
    );
}

/// The counters are 32 bits wide in the C code and wrap: the reads that reached the device are right
/// across the wrap (this test panics in a debug build with a plain subtraction).
#[test]
fn the_device_reads_are_right_across_the_wrap_of_the_counters() {
    // As counted since the setup: calls 2^32 + 10, metadata hits 2^32 + 4, data hits 2^32 - 2.
    let stats = CacheStats {
        meta_hits: 4,
        meta_loads: 0,
        data_hits: u32::MAX - 1,
        data_loads: 0,
        calls: 10,
    };
    assert_eq!(stats.device_reads(), 8);
    let none = CacheStats::default();
    assert_eq!(none.device_reads(), 0);
}
