// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The map of predecessors of the list of metadata pairs (littlefs `lfs_fs_pred`, issue #646).
//!
//! Removing or moving a directory finds the pair before the directory's pair. The release walks the
//! list of pairs from its head to find it; the map answers from memory. A wrong answer corrupts the
//! volume, so every test here runs the same calls on two volumes, one with the map (and with the
//! check that compares the map with a walk after every commit) and one without it, and demands the
//! same results, the same tree and the same disk byte for byte. The deliberate breaks of the map
//! (`break-datafs-pred-*`) make these tests fail: see `cargo xtask datafs-breaks`.

use crate::fs::{Fs, Open, Storage};
use crate::mem::{MemDevice, Survive};
use crate::server::recover_orphans;
use crate::tests::{Tree, read_tree};
use crate::{BLOCK_SECTORS, Device};
use std::boxed::Box;
use std::format;
use std::string::String;
use std::vec::Vec;

type Vol = Fs<'static, MemDevice>;

std::thread_local! {
    /// The memory of the volumes that are done with: the tests make thousands of volumes.
    static POOL: std::cell::RefCell<Vec<&'static mut Storage>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// The device of a volume that is done with, its memory kept for the next one.
fn retire(fs: Vol) -> MemDevice {
    let (device, state) = fs.into_parts();
    POOL.with(|p| p.borrow_mut().push(state));
    device
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// `device` as a volume with the map `map` (and its check, which has to exist in this build) and
/// wear levelling every `cycles` compactions (-1 is the service's).
fn attach(device: MemDevice, map: bool, cycles: i32) -> Vol {
    let state: &'static mut Storage = POOL
        .with(|p| p.borrow_mut().pop())
        .unwrap_or_else(|| Box::leak(Storage::boxed()));
    let mut fs = Fs::new(device, state).unwrap();
    fs.set_cache(false);
    fs.set_block_cycles(cycles);
    fs.set_pred_map(map);
    if map {
        assert!(
            fs.set_pred_check(true),
            "this build has no check of the map"
        );
    }
    fs
}

fn mounted(device: &MemDevice, map: bool, cycles: i32) -> Vol {
    let mut fs = attach(device.clone(), map, cycles);
    fs.mount().unwrap();
    fs
}

fn settle(mut fs: Vol) -> MemDevice {
    fs.unmount().unwrap();
    let mut device = retire(fs);
    device.flush().unwrap();
    device
}

const DIRS: [&str; 12] = [
    "/a0", "/a1", "/a2", "/a3", "/a0/s0", "/a0/s1", "/a1/s0", "/a1/s1", "/a2/s0", "/b0", "/b1",
    "/b2",
];

fn long_name(dir: &str, i: usize) -> String {
    format!("{dir}/a-name-that-is-long-enough-to-fill-a-pair-of-metadata-quickly-{i:03}")
}

fn make_files(fs: &mut Vol, dir: &str, from: usize, to: usize) {
    for i in from..to {
        if let Ok(f) = fs.open(long_name(dir, i).as_bytes(), Open::WRITE.with(Open::CREATE)) {
            let _ = fs.close(f);
        }
    }
}

/// A volume of 16 MiB with directories that have a few pairs each, as an image.
fn base(cycles: i32) -> MemDevice {
    let mut fs = attach(MemDevice::new(4096 * BLOCK_SECTORS), false, cycles);
    fs.format().unwrap();
    fs.mount().unwrap();
    for d in DIRS {
        fs.mkdir(d.as_bytes()).unwrap();
    }
    for d in ["/a0", "/a1", "/b0"] {
        make_files(&mut fs, d, 0, 75);
    }
    make_files(&mut fs, "/a2", 0, 10);
    settle(fs)
}

/// One call of a random sequence, its kind and what it answered.
fn call(fs: &mut Vol, rng: &mut Rng) -> (usize, String) {
    let kind = rng.below(9);
    let a = DIRS[rng.below(DIRS.len())];
    let b = DIRS[rng.below(DIRS.len())];
    let n = rng.below(80);
    let answer = match kind {
        0 => format!(
            "{:?}",
            fs.mkdir(format!("{}/m{}", DIRS[n % 4], rng.below(2)).as_bytes())
        ),
        1 => format!("{:?}", fs.remove(a.as_bytes())),
        2 => format!(
            "{:?}",
            fs.rename(a.as_bytes(), format!("{b}/r{}", rng.below(3)).as_bytes())
        ),
        3 => {
            make_files(fs, a, n, n + 1 + rng.below(30));
            String::new()
        }
        4 => format!("{:?}", fs.remove(long_name(a, n).as_bytes())),
        5 => format!(
            "{:?}",
            fs.rename(long_name(a, n).as_bytes(), long_name(b, n).as_bytes())
        ),
        // A rename over an existing directory (the removal of the one it replaces), and with a
        // longer name.
        6 => format!(
            "{:?}",
            fs.rename(
                format!("{}/m{}", DIRS[n % 4], rng.below(2)).as_bytes(),
                format!("{}/m{}", DIRS[(n / 4) % 4], rng.below(2)).as_bytes()
            )
        ),
        7 => format!(
            "{:?}",
            fs.rename(
                a.as_bytes(),
                format!("{b}/a-directory-with-a-very-long-name-{}", rng.below(2)).as_bytes()
            )
        ),
        _ => format!("{:?} {:?}", fs.unmount(), fs.mount()),
    };
    (kind, answer)
}

/// The tree, and the disk after a clean unmount.
fn finish(mut fs: Vol) -> (Tree, Vec<u8>) {
    let tree = read_tree(&mut fs).unwrap();
    (tree, settle(fs).medium().to_vec())
}

#[test]
fn random_calls_leave_the_disk_of_the_walk() {
    for cycles in [-1, 2, 3] {
        let image = base(cycles);
        let mut kinds = [0usize; 9];
        let mut done = [0usize; 9];
        for seed in 0..6u64 {
            let mut with = mounted(&image, true, cycles);
            let mut without = mounted(&image, false, cycles);
            let (mut r1, mut r2) = (Rng(seed), Rng(seed));
            for step in 0..120 {
                let (k1, a1) = call(&mut with, &mut r1);
                let (k2, a2) = call(&mut without, &mut r2);
                assert_eq!(
                    (k1, &a1),
                    (k2, &a2),
                    "cycles {cycles} seed {seed} step {step}: the calls answered differently"
                );
                kinds[k1] += 1;
                done[k1] += usize::from(a1.starts_with("Ok") || a1.is_empty());
            }
            // The state of the map after a sequence with no failure: valid, and built again by a
            // lookup only after a pair moved to another block (wear levelling).
            let (state, pairs, builds) = with.pred_state();
            assert_eq!(
                state, 1,
                "cycles {cycles} seed {seed}: the map is not valid"
            );
            assert!(pairs > 3);
            // The count of the map is the count of the walk, with no read.
            let reads = with.device().reads;
            assert_eq!(
                with.pairs_from_map(),
                Some(with.metadata_pairs().unwrap().0)
            );
            assert!(with.device().reads > reads);
            let reads = with.device().reads;
            let _ = with.pairs_from_map();
            assert_eq!(with.device().reads, reads);
            if cycles < 0 {
                assert_eq!(builds, 0, "seed {seed}: a lookup built the map again");
            }
            let (t1, d1) = finish(with);
            let (t2, d2) = finish(without);
            assert!(t1 == t2, "cycles {cycles} seed {seed}: the trees differ");
            assert!(d1 == d2, "cycles {cycles} seed {seed}: the disks differ");
        }
        // Every kind of call ran and did something on some seed.
        for k in 0..9 {
            assert!(kinds[k] > 0 && done[k] > 0, "kind {k}: {kinds:?} {done:?}");
        }
    }
}

#[test]
fn a_map_that_does_not_fit_is_off_and_the_walk_answers() {
    // 64 cells hold 33 pairs and the volume has more at the mount; 256 hold 135 and the volume
    // grows past that in the sequence. The disk is the walk's either way.
    for cells in [24u32, 64, 256, 4096] {
        let image = base(-1);
        let run = |map: bool| {
            let mut fs = attach(image.clone(), map, -1);
            fs.set_pred_cells(if map { cells } else { 0 });
            fs.mount().unwrap();
            let mut rng = Rng(u64::from(cells));
            let mut log = String::new();
            for _ in 0..150 {
                let (k, a) = call(&mut fs, &mut rng);
                log.push_str(&format!("{k}:{a};"));
            }
            let _ = fs.mkdir(b"/zz");
            make_files(&mut fs, "/zz", 0, 300);
            let state = fs.pred_state();
            let (tree, disk) = finish(fs);
            (log, tree, disk, state)
        };
        let (l1, t1, d1, s1) = run(true);
        let (l2, t2, d2, _) = run(false);
        assert!(
            l1 == l2 && t1 == t2 && d1 == d2,
            "{cells} cells: the volumes differ"
        );
        // Off for good (the state 0) when the pairs outgrow the cells (24 cells: at the mount, 64:
        // in the sequence), else valid.
        assert_eq!(s1.0, u32::from(cells >= 256), "{cells} cells: {s1:?}");
    }
}

#[test]
fn a_directory_that_loses_its_pairs_one_by_one_leaves_the_disk_of_the_walk() {
    // The files of a directory go in the order they were made and then in the order of the
    // pairs from the end: a pair that has lost its last entry is taken out of the list.
    for order in 0..3 {
        let image = base(-1);
        let mut with = mounted(&image, true, -1);
        let mut without = mounted(&image, false, -1);
        let mut names: Vec<usize> = (0..75).collect();
        match order {
            1 => names.reverse(),
            2 => names.sort_by_key(|i| (i * 37) % 75),
            _ => {}
        }
        let before = with.metadata_pairs().unwrap().0;
        for i in names {
            for fs in [&mut with, &mut without] {
                fs.remove(long_name("/a0", i).as_bytes()).unwrap();
            }
        }
        let after = with.metadata_pairs().unwrap().0;
        assert!(after < before, "no pair was taken out: {before} {after}");
        // The directory is empty and goes, and a new one takes its name.
        for fs in [&mut with, &mut without] {
            fs.remove(b"/a0/s0").unwrap();
            fs.remove(b"/a0/s1").unwrap();
            fs.remove(b"/a0").unwrap();
            fs.mkdir(b"/a0").unwrap();
        }
        assert_eq!(with.pred_state().2, 0);
        let (t1, d1) = finish(with);
        let (t2, d2) = finish(without);
        assert!(t1 == t2 && d1 == d2, "order {order}: the volumes differ");
    }
}

/// The calls a cut or a failure lands in, with the sequence that follows them on both volumes.
type Op = fn(&mut Vol);

fn ops() -> [(&'static str, Op); 8] {
    [
        ("mkdir", |fs| {
            let _ = fs.mkdir(b"/a3/new");
        }),
        ("mkdir in the middle of a list", |fs| {
            let _ = fs.mkdir(b"/a0/s1/new");
        }),
        ("rmdir", |fs| {
            let _ = fs.remove(b"/b1");
        }),
        ("rename over a directory", |fs| {
            let _ = fs.rename(b"/b2", b"/b1");
        }),
        ("rename with a longer name", |fs| {
            let _ = fs.rename(
                b"/a1/s0",
                b"/a1/a-directory-with-a-name-that-is-longer-than-the-old-one-by-far",
            );
        }),
        ("creates that split a pair", |fs| {
            make_files(fs, "/a2", 10, 40)
        }),
        // An open directory that has been read to its end: when the creates split its pair, the
        // commit refetches the tail for the open iterator, a read after the commit is on the disk.
        ("creates that split a pair with the directory open", |fs| {
            if let Ok(d) = fs.opendir(b"/a2") {
                while let Ok(Some(_)) = fs.readdir(d) {}
                // Names that sort before the ones read: the iterator moves up with each, and past
                // the split it is on the tail.
                for i in 0..40 {
                    let name = format!(
                        "/a2/0-a-name-that-is-long-enough-to-fill-a-pair-of-metadata-{i:03}"
                    );
                    if let Ok(f) = fs.open(name.as_bytes(), Open::WRITE.with(Open::CREATE)) {
                        let _ = fs.close(f);
                    }
                }
                let _ = fs.closedir(d);
            }
        }),
        ("unlinks that empty a pair", |fs| {
            for i in 0..40 {
                let _ = fs.remove(long_name("/a1", i).as_bytes());
            }
        }),
    ]
}

/// The calls that follow, on a volume that was cut or failed and is mounted again.
fn follow(fs: &mut Vol) -> String {
    // The first calls are commits that the next lookup and the check meet at once.
    let mut log = format!("{:?}", fs.mkdir(b"/b0/touch"));
    log.push_str(&format!("{:?}", fs.rename(b"/b0/touch", b"/b0/touched")));
    let mut rng = Rng(9);
    for _ in 0..14 {
        let (k, a) = call(fs, &mut rng);
        log.push_str(&format!("{k}:{a};"));
    }
    log.push_str(&format!("{:?}", fs.remove(b"/b2")));
    log.push_str(&format!("{:?}", fs.remove(b"/b1")));
    log.push_str(&format!("{:?}", fs.rename(b"/a2", b"/a3/moved")));
    log
}

/// A volume that was cut: what the machine finds after it starts again.
fn after_cut(dev: &MemDevice, map: bool, cycles: i32) -> (String, Tree, Vec<u8>) {
    let mut fs = attach(dev.clone(), map, cycles);
    fs.mount().unwrap();
    recover_orphans(&mut fs).unwrap();
    let log = follow(&mut fs);
    let (tree, disk) = finish(fs);
    (log, tree, disk)
}

const SURVIVE: usize = 4;

fn survive_set(cut: u64, i: usize) -> Survive {
    [
        Survive::None,
        Survive::All,
        Survive::Prefix(1),
        Survive::Random(cut + 5),
    ][i]
}

fn cut_at_every_sector(cycles: i32, only: Option<&str>) {
    let image = base(cycles);
    for (name, op) in ops() {
        if only.is_some_and(|o| o != name) {
            continue;
        }
        let mut probe = mounted(&image, false, cycles);
        let before = probe.device().written;
        op(&mut probe);
        let sectors = probe.device().written - before;
        for cut in 0..=sectors {
            for i in 0..SURVIVE {
                // The cut call runs on both volumes: a failure of the check of the map in it would
                // stop the call early and leave another disk than the walk's.
                let cut_run = |map: bool| {
                    let mut fs = mounted(&image, map, cycles);
                    fs.device().cut_after(Some(cut));
                    op(&mut fs);
                    let mut dev = retire(fs);
                    dev.power_cycle(survive_set(cut, i));
                    dev
                };
                let dev = cut_run(true);
                let plain = cut_run(false);
                assert!(
                    dev.medium() == plain.medium(),
                    "{name}, cut {cut} {i}: the disks differ before the mount"
                );
                let (l1, t1, d1) = after_cut(&dev, true, cycles);
                let (l2, t2, d2) = after_cut(&dev, false, cycles);
                assert!(
                    l1 == l2,
                    "{name}, cut {cut} {i}: the calls differ:\n{l1}\n{l2}"
                );
                assert!(t1 == t2, "{name}, cut {cut} {i}: the trees differ");
                assert!(d1 == d2, "{name}, cut {cut} {i}: the disks differ");
            }
        }
    }
}

#[test]
fn a_cut_at_every_sector_of_the_calls_that_change_the_list_leaves_the_disk_of_the_walk() {
    cut_at_every_sector(-1, None);
}

#[test]
fn with_wear_levelling_a_cut_at_every_sector_leaves_the_disk_of_the_walk() {
    // Pairs move to new blocks, and a cut leaves half-orphans the repair finds.
    cut_at_every_sector(3, Some("rename over a directory"));
    cut_at_every_sector(3, Some("creates that split a pair"));
    cut_at_every_sector(2, Some("rmdir"));
}

/// The same failure on both volumes, then the same calls: the answers, the tree and the disk do not
/// differ, and the map never says anything the walk does not (the check fails a commit that does).
fn failure_at_every_write(cycles: i32, bad_block: bool) {
    let image = base(cycles);
    for (name, op) in ops() {
        let mut probe = mounted(&image, false, cycles);
        let before = probe.device().programs;
        op(&mut probe);
        let writes = probe.device().programs - before;
        for k in 0..writes {
            let run = |map: bool| {
                let mut fs = mounted(&image, map, cycles);
                if bad_block {
                    fs.set_bad_prog(k as u32 + 1);
                } else {
                    fs.device().fail_write_after(Some(k));
                }
                op(&mut fs);
                fs.device().fail_write_after(None);
                fs.set_bad_prog(0);
                let log = follow(&mut fs);
                let (tree, disk) = finish(fs);
                (log, tree, disk)
            };
            let (l1, t1, d1) = run(true);
            let (l2, t2, d2) = run(false);
            let kind = if bad_block { "bad block" } else { "IO error" };
            assert!(
                l1 == l2,
                "{name}, {kind} at write {k}: the calls differ:\n{l1}\n{l2}"
            );
            assert!(t1 == t2, "{name}, {kind} at write {k}: the trees differ");
            assert!(d1 == d2, "{name}, {kind} at write {k}: the disks differ");
        }
    }
}

#[test]
fn a_failed_write_at_every_write_of_the_calls_that_change_the_list_leaves_the_disk_of_the_walk() {
    failure_at_every_write(-1, false);
}

#[test]
fn a_failed_flush_at_every_commit_leaves_the_disk_of_the_walk() {
    // The flush that closes a commit fails after the checksum is written: the commit is on the disk
    // (the next read sees it) and the call answers with an error, so the map has to be built again.
    let image = base(-1);
    for (name, op) in ops() {
        let mut probe = mounted(&image, false, -1);
        let before = probe.device().flush_calls;
        op(&mut probe);
        let flushes = probe.device().flush_calls - before;
        for k in 0..flushes {
            let run = |map: bool| {
                let mut fs = mounted(&image, map, -1);
                fs.device().fail_flush_after(Some(k));
                op(&mut fs);
                fs.device().fail_flush_after(None);
                // The volume takes no change after a commit the disk refused, so the calls below do
                // not tell a map that stayed: it is asked for.
                assert!(
                    !fs.commit_failed() || fs.pairs_from_map().is_none(),
                    "{name}, flush {k}: the map outlives a failed commit"
                );
                let log = follow(&mut fs);
                let (tree, disk) = finish(fs);
                (log, tree, disk)
            };
            let (l1, t1, d1) = run(true);
            let (l2, t2, d2) = run(false);
            assert!(l1 == l2, "{name}, flush {k}: the calls differ:\n{l1}\n{l2}");
            assert!(t1 == t2, "{name}, flush {k}: the trees differ");
            assert!(d1 == d2, "{name}, flush {k}: the disks differ");
        }
    }
}

#[test]
fn a_failed_read_at_every_read_of_the_calls_that_change_the_list_leaves_a_map_that_is_the_walk() {
    // A read that fails after a commit reached the disk (the refetch of the open directories at the
    // end of the commit) returns an error with the list changed: the map has to be built again. The
    // reads of the two volumes differ (that is the map's point), so the failure lands in different
    // places and the volumes are not compared: the check of the map against the walk, which fails
    // a commit with CORRUPT, must never fire, and the count of the map must be the walk's.
    let image = base(-1);
    for (name, op) in ops() {
        // The calls whose commits refetch (the open directory) and the removals; the others take
        // minutes with the check on.
        if !(name.contains("directory open") || name == "rmdir" || name.starts_with("rename over"))
        {
            continue;
        }
        let mut probe = mounted(&image, true, -1);
        // The check is on in the probe too: its reads are among the ones that fail.
        let before = probe.device().reads;
        op(&mut probe);
        let reads = probe.device().reads - before;
        for k in 0..reads {
            let mut fs = mounted(&image, true, -1);
            fs.device().fail_read_after(Some(k));
            op(&mut fs);
            fs.device().fail_read_after(None);
            let log = follow(&mut fs);
            assert!(
                !log.contains("Corrupt"),
                "{name}, read {k}: the map and the walk differ:\n{log}"
            );
            if let Some(pairs) = fs.pairs_from_map() {
                assert_eq!(pairs, fs.metadata_pairs().unwrap().0, "{name}, read {k}");
            }
            finish(fs);
        }
    }
}

#[test]
fn a_bad_block_at_every_write_moves_the_pair_and_the_map_follows() {
    failure_at_every_write(-1, true);
}

#[test]
fn a_map_that_is_wrong_is_found_out_by_the_check_of_the_tail() {
    // Two cells swap their pairs: the answer of a lookup is a pair whose tail is not the pair that
    // was asked for. The lookup sees that, makes the map invalid and answers by the walk.
    let image = base(-1);
    let mut with = mounted(&image, true, -1);
    let mut without = mounted(&image, false, -1);
    with.set_pred_check(false);
    assert!(with.poison_pred_map());
    for fs in [&mut with, &mut without] {
        for d in ["/b2", "/b1", "/a2/s0"] {
            fs.remove(d.as_bytes()).unwrap();
        }
        fs.rename(b"/a1/s1", b"/a3/s1").unwrap();
    }
    assert!(with.pred_state().2 >= 1, "the map was not built again");
    let (t1, d1) = finish(with);
    let (t2, d2) = finish(without);
    assert!(t1 == t2 && d1 == d2);
}

#[test]
fn the_lookup_costs_a_few_reads_where_the_walk_costs_the_list() {
    // A volume with a few hundred pairs: the removal and the move of a directory behind them.
    let mut base = attach(MemDevice::new(8192 * BLOCK_SECTORS), false, -1);
    base.format().unwrap();
    base.mount().unwrap();
    base.mkdir(b"/z").unwrap();
    for i in 0..6 {
        base.mkdir(format!("/w{i}").as_bytes()).unwrap();
        make_files(&mut base, &format!("/w{i}"), 0, 75);
    }
    for i in 0..30 {
        base.mkdir(format!("/z/d{i}").as_bytes()).unwrap();
    }
    let (pairs, _) = base.metadata_pairs().unwrap();
    let image = settle(base);
    let reads = |map: bool, op: Op| {
        let mut fs = mounted(&image, map, -1);
        fs.set_pred_check(false);
        let before = fs.device().reads;
        op(&mut fs);
        fs.device().reads - before
    };
    let rmdir: Op = |fs| fs.remove(b"/z/d3").unwrap();
    let rename: Op = |fs| fs.rename(b"/z/d4", b"/z/d5").unwrap();
    for (name, op) in [("rmdir", rmdir), ("rename over a directory", rename)] {
        let (with, without) = (reads(true, op), reads(false, op));
        std::println!("{name}: {pairs} pairs, {with} reads with the map, {without} without");
        assert!(with <= 40, "{name}: {with} reads with the map");
        assert!(without >= pairs, "{name}: {without} reads without it");
    }
}

/// The reads of the calls that need the pair before a pair, on volumes at the scale of the plan
/// (`PAIRS_MAX` 2,048 pairs, `DIRS_MAX` 1,024 directories): run it with the map and with the walk of
/// the release, `DATAFS_PRED_MAP=0`:
///
/// ```text
/// CARGO_PROFILE_DEV_OPT_LEVEL=3 [DATAFS_PRED_MAP=0] cargo test -p datafs --lib tests_pred::scale_pred -- --ignored --nocapture
/// ```
#[test]
#[ignore = "slow: volumes with thousands of pairs; run by name"]
fn scale_pred() {
    use crate::tests_scale::{Win, many_pairs_in, mounted as scale_mounted};
    let map = std::env::var("DATAFS_PRED_MAP").is_ok_and(|v| v != "0")
        || std::env::var_os("DATAFS_PRED_MAP").is_none();
    std::println!(
        "\n## Calls that find the pair before a pair, map {}\n",
        if map { "on" } else { "off" }
    );
    std::println!(
        "| dirs | pairs | rmdir | rename over a directory | rename to a longer name | mkdir | unlink that empties a pair |"
    );
    std::println!("|---:|---:|---:|---:|---:|---:|---:|");
    for (dirs, pairs) in [(270, 512), (540, 1024), (1077, 2048)] {
        let (device, p, d) = many_pairs_in(65536, dirs, pairs);
        let reads = |op: &dyn Fn(&mut Vol)| {
            let mut fs = scale_mounted(&device, Win::Whole);
            let before = fs.device().reads;
            op(&mut fs);
            fs.device().reads - before
        };
        let rmdir = reads(&|fs| fs.remove(b"/z/d1").unwrap());
        let over = reads(&|fs| fs.rename(b"/z/d2", b"/z/d3").unwrap());
        let longer = reads(&|fs| {
            fs.rename(
                b"/z/d4",
                b"/z/a-directory-with-a-name-that-is-longer-than-the-old-one-by-far",
            )
            .unwrap()
        });
        let mkdir = reads(&|fs| fs.mkdir(b"/z/newdir").unwrap());
        // The files of /w/s0 in the order they were made: the first pair of the directory empties
        // after its entries are all gone.
        let unlink = reads(&|fs| {
            let mut n = 0;
            let mut worst = 0;
            while n < 400 {
                let before = fs.device().reads;
                if fs.remove(format!("/w/s0/f{n}").as_bytes()).is_err() {
                    break;
                }
                worst = worst.max(fs.device().reads - before);
                n += 1;
            }
            std::println!("   the dearest of {n} unlinks: {worst} reads");
        });
        std::println!(
            "| {d} | {p} | {rmdir} | {over} | {longer} | {mkdir} | {unlink} (400 unlinks) |"
        );
    }
}
