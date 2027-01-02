// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What a lookup takes from the table of a walk in steps (`server/deep.rs`, stafeto#1892): the
//! entries above the directory its walk begins at are those of the walk of its own path, made for
//! the job that runs.

use proto_data as p;
use proto_wire::{Status, Writer};
use std::format;
use std::string::String;
use std::vec::Vec;

use crate::attr::{ATTR_LEN, ATTR_TYPE, Attr};
use crate::server::Prewalk;
use crate::tests_perm::{OTHER, ROOT, Rig};

/// A chain of 40 directories below `at`: paths into it are walked in steps.
fn deep(rig: &mut Rig, at: &str) -> String {
    let mut path = String::from(at);
    for _ in 0..40 {
        path.push_str("/a");
        rig.mkdir(ROOT, path.as_bytes(), 0o777).unwrap();
    }
    path
}

fn dirs(rig: &mut Rig, paths: &[(&str, u32)]) {
    for (path, mode) in paths {
        rig.mkdir(ROOT, path.as_bytes(), *mode).unwrap();
        rig.chmod(ROOT, path.as_bytes(), *mode).unwrap();
    }
}

type Build<'a> = &'a dyn Fn(&mut Writer) -> Result<(), Status>;

fn bytes(build: Build<'_>) -> Vec<u8> {
    let mut w = Writer::new();
    build(&mut w).unwrap();
    w.as_bytes().to_vec()
}

/// The request of `who` as the worker runs it: the steps of the walks, then the job.
fn step(rig: &mut Rig, who: u64, build: Build<'_>) -> Result<(), u32> {
    let request = bytes(build);
    let mut steps = 0;
    while rig.server.prewalk(&mut rig.fs, who, &request, 0) == Prewalk::More {
        steps += 1;
        assert!(steps < 1000, "the walk does not end");
    }
    let reply = rig.server.handle(&mut rig.fs, who, 0, &request);
    rig.server.prewalk_end(0);
    match u32::from_le_bytes(reply.as_bytes()[..4].try_into().unwrap()) {
        0 => Ok(()),
        code => Err(code),
    }
}

fn rename(rig: &mut Rig, who: u64, from: &str, to: &str) -> Result<(), u32> {
    step(rig, who, &|w| p::rename(from.as_bytes(), to.as_bytes(), w))
}

fn stat(rig: &mut Rig, who: u64, path: &str) -> Result<(), u32> {
    step(rig, who, &|w| {
        p::path_call(p::Method::Stat, path.as_bytes(), w)
    })
}

/// `to` is deep and `from` is short, below a directory the walk of `to` entered.
#[test]
fn a_rename_from_a_short_path_to_a_deep_one_runs() {
    let mut rig = Rig::new();
    dirs(&mut rig, &[("/x", 0o755), ("/x/w", 0o755), ("/x/t", 0o755)]);
    let far = deep(&mut rig, "/x/t");
    rig.put(ROOT, b"/x/w/f", 0o644, b"x");
    assert_eq!(
        rename(&mut rig, ROOT, "/x/w/f", &format!("{far}/f")),
        Ok(())
    );
    assert!(rig.stat(ROOT, format!("{far}/f").as_bytes()).is_ok());
}

#[test]
fn a_rename_from_a_deep_path_to_a_short_one_runs() {
    let mut rig = Rig::new();
    dirs(&mut rig, &[("/x", 0o755), ("/x/w", 0o755), ("/x/t", 0o755)]);
    let far = deep(&mut rig, "/x/t");
    rig.put(ROOT, format!("{far}/f").as_bytes(), 0o644, b"x");
    assert_eq!(
        rename(&mut rig, ROOT, &format!("{far}/f"), "/x/w/f"),
        Ok(())
    );
    assert!(rig.stat(ROOT, b"/x/w/f").is_ok());
}

/// A path whose parent is the root has no walk, and no table of a walk serves its
/// lookup. One written there would leave the record of an open directory in a table whose chain
/// knows a closed one at the same depth, and the next walk of that table, which begins where its
/// chain knows, would take the open record for the closed directory (stafeto#1892).
#[test]
fn a_short_path_is_checked_against_the_directories_on_it() {
    let mut rig = Rig::new();
    dirs(
        &mut rig,
        &[
            ("/shut", 0o700),
            ("/shut/w", 0o777),
            ("/shut/w/v", 0o777),
            ("/shut/w/v/u", 0o777),
            ("/open", 0o755),
            ("/open/w", 0o777),
            ("/pub", 0o777),
        ],
    );
    let shut = deep(&mut rig, "/shut/w");
    let far = deep(&mut rig, "/pub");
    rig.put(ROOT, format!("{shut}/x").as_bytes(), 0o666, b"");
    for name in ["f", "h"] {
        rig.put(ROOT, format!("{far}/{name}").as_bytes(), 0o666, b"");
    }
    rig.put(ROOT, b"/r", 0o666, b"");
    let (x, y) = (format!("{shut}/x"), format!("{shut}/y"));
    assert_eq!(rename(&mut rig, ROOT, &x, &y), Ok(()));
    assert_eq!(rename(&mut rig, ROOT, &format!("{far}/f"), "/r"), Ok(()));
    assert_eq!(
        rename(&mut rig, OTHER, &format!("{far}/h"), "/shut/w/v/u/g"),
        Err(p::ACCESS),
        "a file was moved past a directory of mode 0700"
    );
}

/// A file an earlier job left at a depth of a table is not taken for a directory of a later path.
#[test]
fn a_file_of_an_earlier_job_is_not_taken_for_a_directory() {
    let mut rig = Rig::new();
    dirs(
        &mut rig,
        &[
            ("/p", 0o755),
            ("/p/q", 0o755),
            ("/p/q/s", 0o755),
            ("/r", 0o755),
            ("/pub", 0o755),
        ],
    );
    let known = deep(&mut rig, "/p/q/s");
    let far = deep(&mut rig, "/pub");
    rig.put(ROOT, format!("{known}/x").as_bytes(), 0o644, b"");
    for name in ["f", "h"] {
        rig.put(ROOT, format!("{far}/{name}").as_bytes(), 0o644, b"");
    }
    rig.put(ROOT, b"/r/file", 0o644, b"");
    let (x, y) = (format!("{known}/x"), format!("{known}/y"));
    assert_eq!(rename(&mut rig, ROOT, &x, &y), Ok(()));
    assert_eq!(
        rename(&mut rig, ROOT, &format!("{far}/f"), "/r/file"),
        Ok(())
    );
    assert_eq!(
        rename(&mut rig, ROOT, &format!("{far}/h"), "/p/q/s/g"),
        Ok(())
    );
}

/// A mode or an owner changed on a directory is what the next deep job checks: the table of an
/// earlier job holds the record from before.
#[test]
fn a_directory_closed_after_a_deep_job_is_closed_for_the_next_one() {
    for by_owner in [false, true] {
        let mut rig = Rig::new();
        dirs(&mut rig, &[("/x", 0o755), ("/x/y", 0o755)]);
        if by_owner {
            rig.chmod(ROOT, b"/x/y", 0o700).unwrap();
            // The user of `OTHER`.
            rig.chown(ROOT, b"/x/y", 2000, 200).unwrap();
        }
        let far = format!("{}/f", deep(&mut rig, "/x/y"));
        rig.put(ROOT, far.as_bytes(), 0o644, b"");
        assert_eq!(stat(&mut rig, OTHER, &far), Ok(()));
        if by_owner {
            rig.chown(ROOT, b"/x/y", 0, 0).unwrap();
        } else {
            rig.chmod(ROOT, b"/x/y", 0o700).unwrap();
        }
        assert_eq!(stat(&mut rig, OTHER, &far), Err(p::ACCESS), "{by_owner}");
    }
}

/// A table serves the job it was walked for, and only as deep as its walk came.
#[test]
fn a_table_serves_its_own_job_as_far_as_its_walk_came() {
    let mut rig = Rig::new();
    let one = deep(&mut rig, "");
    dirs(&mut rig, &[("/b", 0o755)]);
    let two = deep(&mut rig, "/b");
    let (from, to) = (format!("{one}/f"), format!("{two}/g"));
    let job = bytes(&|w| p::rename(from.as_bytes(), to.as_bytes(), w));
    let other = bytes(&|w| p::path_call(p::Method::Stat, b"/b", w));
    let prewalk =
        |rig: &mut Rig, request: &[u8], id| rig.server.prewalk(&mut rig.fs, ROOT, request, id);
    // The first path is walked and the second waits for its step.
    assert_eq!(prewalk(&mut rig, &job, 0), Prewalk::More);
    assert_eq!(rig.server.test_slot(from.as_bytes()), None);
    // Another job runs between the steps: the owner's table is not its own.
    assert_eq!(prewalk(&mut rig, &other, 1), Prewalk::Run);
    assert_eq!(rig.server.test_slot(from.as_bytes()), None);
    rig.server.prewalk_end(1);
    assert_eq!(prewalk(&mut rig, &job, 0), Prewalk::Run);
    assert_eq!(rig.server.test_slot(from.as_bytes()), Some((0, 40)));
    rig.server.prewalk_end(0);
    // A walk that stops at a missing name serves no deeper than it came.
    let missing = format!("{}/no/such/name", &one[..2 * 10]) + &"/b".repeat(30);
    let job = bytes(&|w| p::path_call(p::Method::Stat, missing.as_bytes(), w));
    assert_eq!(prewalk(&mut rig, &job, 2), Prewalk::Run);
    let depth = rig.server.test_slot(missing.as_bytes()).map(|s| s.1);
    assert!(depth.is_some_and(|d| d <= 10), "{depth:?}");
}

/// `job` of `who` with `change` made between the walk of its first deep path and that of its
/// second.
fn between(
    rig: &mut Rig,
    who: u64,
    job: Build<'_>,
    change: impl FnOnce(&mut Rig),
) -> Result<(), u32> {
    let request = bytes(job);
    assert_eq!(
        rig.server.prewalk(&mut rig.fs, who, &request, 0),
        Prewalk::More
    );
    change(rig);
    let mut steps = 0;
    while rig.server.prewalk(&mut rig.fs, who, &request, 0) == Prewalk::More {
        steps += 1;
        assert!(steps < 1000, "the walk does not end");
    }
    let reply = rig.server.handle(&mut rig.fs, who, 0, &request);
    rig.server.prewalk_end(0);
    match u32::from_le_bytes(reply.as_bytes()[..4].try_into().unwrap()) {
        0 => Ok(()),
        code => Err(code),
    }
}

/// `/p/<name>` of `mode` with the chains `x` and `y` below it and a file in the first: their deep
/// ends.
fn two_chains(rig: &mut Rig, name: &str, mode: u32) -> [String; 2] {
    let top = format!("/p/{name}");
    dirs(rig, &[(&top, 0o777)]);
    let ends = ["x", "y"].map(|c| {
        dirs(rig, &[(&format!("{top}/{c}"), 0o777)]);
        deep(rig, &format!("{top}/{c}"))
    });
    rig.put(ROOT, format!("{}/f", ends[0]).as_bytes(), 0o666, b"");
    rig.chmod(ROOT, top.as_bytes(), mode).unwrap();
    ends
}

/// A rename of two deep paths below `/p/s` by another user, with `change` between their walks.
/// `missing` puts a name that no directory has before the last of `from`.
fn rename_across(
    rig: &mut Rig,
    [x, y]: &[String; 2],
    missing: bool,
    change: impl FnOnce(&mut Rig),
) -> Result<(), u32> {
    let from = format!("{x}/{}f", if missing { "none/" } else { "" });
    let to = format!("{y}/g");
    between(
        rig,
        OTHER,
        &|w| p::rename(from.as_bytes(), to.as_bytes(), w),
        change,
    )
}

#[test]
fn a_directory_opened_between_the_walks_of_a_job_is_open_for_both_paths() {
    let mut rig = Rig::new();
    dirs(&mut rig, &[("/p", 0o755)]);
    let ends = two_chains(&mut rig, "s", 0o700);
    let got = rename_across(&mut rig, &ends, false, |rig| {
        rig.chmod(ROOT, b"/p/s", 0o777).unwrap();
    });
    assert_eq!(got, Ok(()));
}

/// The missing name shows which record of `/p/s` the lookup of `from` took: past a closed
/// directory the answer is ACCESS, and past an open one NO_ENTRY.
#[test]
fn a_directory_closed_between_the_walks_of_a_job_hides_the_names_below_it() {
    let mut rig = Rig::new();
    dirs(&mut rig, &[("/p", 0o755)]);
    let ends = two_chains(&mut rig, "s", 0o777);
    let got = rename_across(&mut rig, &ends, true, |rig| {
        rig.chmod(ROOT, b"/p/s", 0o700).unwrap();
    });
    assert_eq!(got, Err(p::ACCESS));
}

/// The same the other way round: a walk that ended at the missing name is not made again, and the
/// lookup of `from` takes the record of `/p/s` from what is newer than its table.
#[test]
fn a_directory_opened_after_a_walk_that_failed_shows_the_missing_name() {
    let mut rig = Rig::new();
    dirs(&mut rig, &[("/p", 0o755)]);
    let [x, y] = two_chains(&mut rig, "s", 0o700);
    // The name is missing above the parent's entry, where the walk in steps goes.
    let (from, to) = (format!("{x}/none/none/f"), format!("{y}/g"));
    let job = |w: &mut Writer| p::rename(from.as_bytes(), to.as_bytes(), w);
    let got = between(&mut rig, OTHER, &job, |rig| {
        rig.chmod(ROOT, b"/p/s", 0o777).unwrap();
    });
    assert_eq!(got, Err(p::NO_ENTRY));
}

/// The directory is renamed away and another takes its name: the record of the new one counts.
#[test]
fn a_directory_swapped_between_the_walks_of_a_job_is_checked_as_the_new_one() {
    for (before, after, missing, want) in [
        (0o700, 0o777, false, Ok(())),
        (0o777, 0o700, true, Err(p::ACCESS)),
    ] {
        let mut rig = Rig::new();
        dirs(&mut rig, &[("/p", 0o755)]);
        let ends = two_chains(&mut rig, "s", before);
        two_chains(&mut rig, "new", after);
        let got = rename_across(&mut rig, &ends, missing, |rig| {
            rig.call(ROOT, |w| p::rename(b"/p/s", b"/p/old", w))
                .unwrap();
            rig.call(ROOT, |w| p::rename(b"/p/new", b"/p/s", w))
                .unwrap();
        });
        assert_eq!(got, want, "{before:o} then {after:o}");
    }
}

/// Both paths of a rename in one directory: the lookups of both read the table of the walk of the
/// first, and a directory closed between the walks, or another under its name, is closed for both.
#[test]
fn a_rename_in_a_deep_directory_closed_between_its_walks_is_refused() {
    for swap in [false, true] {
        let mut rig = Rig::new();
        dirs(&mut rig, &[("/p", 0o755)]);
        let [x, _] = two_chains(&mut rig, "s", 0o777);
        two_chains(&mut rig, "new", 0o700);
        let (from, to) = (format!("{x}/f"), format!("{x}/g"));
        let job = |w: &mut Writer| p::rename(from.as_bytes(), to.as_bytes(), w);
        let got = between(&mut rig, OTHER, &job, |rig| {
            if swap {
                rig.call(ROOT, |w| p::rename(b"/p/s", b"/p/old", w))
                    .unwrap();
                rig.call(ROOT, |w| p::rename(b"/p/new", b"/p/s", w))
                    .unwrap();
            } else {
                rig.chmod(ROOT, b"/p/s", 0o700).unwrap();
            }
        });
        assert_eq!(got, Err(p::ACCESS), "swap {swap}");
        // Nothing moved: the file is where it was, in both trees after a swap.
        assert!(rig.stat(ROOT, from.as_bytes()).is_ok(), "swap {swap}");
        assert!(rig.stat(ROOT, to.as_bytes()).is_err(), "swap {swap}");
        if swap {
            let old = from.replacen("/p/s", "/p/old", 1);
            assert!(rig.stat(ROOT, old.as_bytes()).is_ok());
        }
    }
}

/// `/` has no directory above it to begin at: a change of its mode forgets every chain.
#[test]
fn a_change_of_the_root_between_the_walks_of_a_job_is_seen() {
    let mut rig = Rig::new();
    dirs(&mut rig, &[("/p", 0o755)]);
    let ends = two_chains(&mut rig, "s", 0o777);
    rig.chmod(ROOT, b"/", 0o700).unwrap();
    let got = rename_across(&mut rig, &ends, false, |rig| {
        rig.chmod(ROOT, b"/", 0o755).unwrap();
    });
    assert_eq!(got, Ok(()));
}

/// A change of the tree for the random run: `turn` names what a rename leaves behind.
fn change(rig: &mut Rig, dir: &str, how: usize) {
    let bottom = format!("{dir}{}", "/a".repeat(40));
    let who = ROOT;
    let mode = [0o777, 0o700][how % 2];
    match how / 2 {
        0 => {
            let _ = rig.chmod(who, dir.as_bytes(), mode);
        }
        // The user of `OTHER` or the superuser owns it: its mode counts for one of them.
        1 => {
            let (uid, gid) = [(2000, 200), (0, 0)][how % 2];
            let _ = rig.chown(who, dir.as_bytes(), uid, gid);
        }
        // Away and back under another name's mode: the directory of the name is another one.
        2 => {
            let aside = format!("{dir}.aside");
            if rig
                .call(who, |w| p::rename(dir.as_bytes(), aside.as_bytes(), w))
                .is_ok()
            {
                let _ = rig.mkdir(who, dir.as_bytes(), mode);
                let _ = rig.chmod(who, dir.as_bytes(), mode);
                let _ = rig.call(who, |w| p::path_call(p::Method::Rmdir, dir.as_bytes(), w));
                let _ = rig.call(who, |w| p::rename(aside.as_bytes(), dir.as_bytes(), w));
                let _ = rig.chmod(who, dir.as_bytes(), mode);
            }
        }
        // The deepest directory of the chain goes and comes again, empty.
        _ => {
            for name in ["f", "g", "h"] {
                let path = format!("{bottom}/{name}");
                let _ = rig.call(who, |w| p::path_call(p::Method::Unlink, path.as_bytes(), w));
            }
            let _ = rig.call(who, |w| {
                p::path_call(p::Method::Rmdir, bottom.as_bytes(), w)
            });
            let _ = rig.mkdir(who, bottom.as_bytes(), mode);
            let path = format!("{bottom}/f");
            if let Ok(h) = rig.open(who, path.as_bytes(), p::WRITE | p::CREATE, 0o666) {
                rig.close(who, h);
            }
        }
    }
}

/// The same operations on two volumes, in steps on one and by the plain walk on the other: every
/// answer is the same. Deep and short paths, renames between them, two users, and changes of the
/// tree before a job and between its steps. The job runs after the change, whenever it began to
/// walk, so the plain walk of the changed volume is the one answer.
#[test]
fn the_walk_in_steps_answers_as_the_plain_walk_does() {
    const TOPS: [&str; 5] = ["/x", "/x/y", "/x/z", "/x/y/u", "/q"];
    let build = || {
        let mut rig = Rig::new();
        let mut all = Vec::new();
        dirs(&mut rig, &TOPS.map(|t| (t, 0o777)));
        for top in TOPS {
            all.push(String::from(top));
            all.push(deep(&mut rig, top));
        }
        for dir in &all {
            rig.put(ROOT, format!("{dir}/f").as_bytes(), 0o666, b"");
        }
        (rig, all)
    };
    let mut between_steps = 0;
    for round in 0..4u64 {
        let (mut steps, places) = build();
        let (mut plain, _) = build();
        let mut seed = 0x2545_f491_4f6c_dd1du64 + round;
        let mut next = move |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        for turn in 0..1500 {
            let who = [ROOT, OTHER][next(2)];
            let name = |at: usize, n: usize| format!("{}/{}", places[at], ["f", "g", "h"][n]);
            // Deep places are the odd ones: most renames are between two of them.
            let mut place = || match next(4) {
                0 => next(places.len()),
                _ => 2 * next(TOPS.len()) + 1,
            };
            let (a, b) = (place(), place());
            let (from, to) = (name(a, next(3)), name(b, next(3)));
            let request = match next(3) {
                0 => bytes(&|w| p::path_call(p::Method::Stat, from.as_bytes(), w)),
                _ => bytes(&|w| p::rename(from.as_bytes(), to.as_bytes(), w)),
            };
            let now = (next(3) != 0).then(|| (TOPS[next(TOPS.len())], next(8)));
            let got = {
                let mut more = steps.server.prewalk(&mut steps.fs, who, &request, 0);
                if let Some((dir, how)) = now {
                    between_steps += usize::from(more == Prewalk::More);
                    change(&mut steps, dir, how);
                }
                let mut n = 0;
                loop {
                    more = steps.server.prewalk(&mut steps.fs, who, &request, 0);
                    if more == Prewalk::Run {
                        break;
                    }
                    n += 1;
                    assert!(n < 1000);
                }
                let reply = steps.server.handle(&mut steps.fs, who, 0, &request);
                steps.server.prewalk_end(0);
                reply
            };
            if let Some((dir, how)) = now {
                change(&mut plain, dir, how);
            }
            plain.fs.clear_chains();
            let want = plain.server.handle(&mut plain.fs, who, 0, &request);
            assert_eq!(
                got.as_bytes()[..4],
                want.as_bytes()[..4],
                "round {round} turn {turn}: who {who} change {now:?} from {from} to {to}"
            );
        }
    }
    assert!(between_steps > 500, "{between_steps}");
}

/// The volume mounted again, with nothing in the cache: a walk of a deep path reads enough to end
/// its turn.
fn cold(rig: &mut Rig) {
    rig.fs.unmount().unwrap();
    rig.fs.mount().unwrap();
    rig.call(ROOT, p::statfs).unwrap();
    rig.fs.set_cache(true);
}

/// The worker's loop over `jobs`, the queued jobs of one run: a request (`None` is the end of the
/// session), its owner, and the order it came in. A job that ends a step goes to the end of the
/// queue, as the worker's does. The order the jobs ran in, by their place in the slice given.
fn drain(rig: &mut Rig, jobs: &[(u64, Option<&[u8]>)], walked: usize) -> std::vec::Vec<usize> {
    // The first `walked` jobs took their first step before the others came.
    let mut ticket: std::vec::Vec<u64> = (0..jobs.len() as u64).collect();
    let mut last = jobs.len() as u64;
    for (id, (owner, request)) in jobs.iter().enumerate().take(walked) {
        let more = rig
            .server
            .prewalk(&mut rig.fs, *owner, request.unwrap(), id);
        assert_eq!(more, Prewalk::More);
        ticket[id] = last;
        last += 1;
    }
    let mut left: std::vec::Vec<usize> = (0..jobs.len()).collect();
    let mut ran = std::vec::Vec::new();
    let mut turns = 0;
    while !left.is_empty() {
        turns += 1;
        assert!(turns < 1000, "a job waits for ever: {left:?}");
        let seen: std::vec::Vec<_> = left
            .iter()
            .map(|&id| crate::server::Candidate {
                id,
                ticket: ticket[id],
                owner: jobs[id].0,
                queued_at: id as u64,
                request: jobs[id].1.unwrap_or(crate::server::GONE_REQUEST),
            })
            .collect();
        let id = rig.server.pick(&seen).run.expect("no job runs");
        let (owner, request) = jobs[id];
        match request {
            None => rig.server.gone(&mut rig.fs, owner),
            Some(request) => {
                if rig.server.prewalk(&mut rig.fs, owner, request, id) == Prewalk::More {
                    ticket[id] = last;
                    last += 1;
                    continue;
                }
                rig.server.handle(&mut rig.fs, owner, 0, request);
                rig.server.prewalk_end(id);
            }
        }
        ran.push(id);
        left.retain(|&k| k != id);
    }
    ran
}

/// A client that goes between the steps of the walk of its job: the end of its session waits for
/// the job, so that the job opens nothing after it.
#[test]
fn a_client_gone_between_the_steps_of_a_walk_leaves_no_session() {
    let mut rig = Rig::new();
    let far = format!("{}/f", deep(&mut rig, ""));
    rig.put(ROOT, far.as_bytes(), 0o666, b"");
    dirs(&mut rig, &[("/s", 0o755), ("/s/t", 0o755)]);
    let client = p::SERVICE | 7;
    let open = bytes(&|w| p::open(far.as_bytes(), p::READ, 0, w));
    let short = bytes(&|w| p::path_call(p::Method::Stat, b"/s/t", w));
    // The walk owns the chains; another client's deep job waits behind it, and that client goes.
    let next = p::SERVICE | 8;
    cold(&mut rig);
    let ran = drain(
        &mut rig,
        &[
            (client, Some(&open)),
            (client, None),
            (next, Some(&open)),
            (next, None),
        ],
        1,
    );
    assert_eq!(ran, [0, 1, 2, 3]);
    assert_eq!(
        rig.server.test_sessions(client),
        0,
        "a session of a gone client"
    );
    assert_eq!(rig.server.test_sessions(next), 0);
    // A client that comes under the label of one that is still to close runs after its end.
    cold(&mut rig);
    let ran = drain(
        &mut rig,
        &[
            (client, Some(&open)),
            (client, None),
            (client, Some(&short)),
        ],
        1,
    );
    assert_eq!(ran, [0, 1, 2]);
}

/// A path whose parent is not walked for has no table of a walk while its job is in hand.
#[test]
fn a_path_that_is_not_walked_has_no_table_while_its_job_is_in_hand() {
    let mut rig = Rig::new();
    let far = format!("{}/f", deep(&mut rig, ""));
    rig.put(ROOT, far.as_bytes(), 0o666, b"");
    let job = bytes(&|w| p::rename(far.as_bytes(), b"/r", w));
    while rig.server.prewalk(&mut rig.fs, ROOT, &job, 0) == Prewalk::More {}
    assert!(rig.server.test_slot(far.as_bytes()).is_some());
    assert_eq!(rig.server.test_slot(b"/r"), None, "a table of no walk");
    rig.server.prewalk_end(0);
}

/// A directory of the way changes its mode after each of the first turns of a job, more often
/// than a walk is made again, and closes at last: the job is refused.
#[test]
fn a_directory_closed_after_the_last_walk_of_a_job_refuses_it() {
    let mut rig = Rig::new();
    dirs(&mut rig, &[("/p", 0o755)]);
    let [x, y] = two_chains(&mut rig, "s", 0o777);
    let (from, to) = (format!("{x}/f"), format!("{y}/g"));
    let job = bytes(&|w| p::rename(from.as_bytes(), to.as_bytes(), w));
    let mut modes = [0o755, 0o777, 0o755, 0o700].into_iter();
    let mut turns = 0;
    while rig.server.prewalk(&mut rig.fs, OTHER, &job, 0) == Prewalk::More {
        if let Some(mode) = modes.next() {
            rig.chmod(ROOT, b"/p/s", mode).unwrap();
        }
        turns += 1;
        assert!(turns < 1000, "the walk does not end");
    }
    assert_eq!(modes.next(), None, "the job had fewer turns than changes");
    let reply = rig.server.handle(&mut rig.fs, OTHER, 0, &job);
    rig.server.prewalk_end(0);
    let code = u32::from_le_bytes(reply.as_bytes()[..4].try_into().unwrap());
    assert_eq!(
        code,
        p::ACCESS,
        "a file was moved below a directory of mode 0700"
    );
}

/// A directory closed after the walk of `from` ended at a missing name: the answer says nothing of
/// the names below it. A lookup that began at the chain of the other path would take the record of
/// `/p/s` from the table of the walk made while it was open, and answer NO_ENTRY.
#[test]
fn a_directory_closed_after_a_walk_that_failed_hides_the_missing_name() {
    let mut rig = Rig::new();
    dirs(&mut rig, &[("/p", 0o755)]);
    let [x, y] = two_chains(&mut rig, "s", 0o777);
    let (from, to) = (format!("{x}/none/none/f"), format!("{y}/g"));
    let job = |w: &mut Writer| p::rename(from.as_bytes(), to.as_bytes(), w);
    let got = between(&mut rig, OTHER, &job, |rig| {
        rig.chmod(ROOT, b"/p/s", 0o700).unwrap();
    });
    assert_eq!(got, Err(p::ACCESS));
}

/// A job that runs after the end of its session, which a lease held back while that end ran, makes
/// no session: nobody would close it, and the service has 128 of them. A BIND or a WINDOW that
/// comes late makes none either.
#[test]
fn a_job_that_runs_after_the_end_of_its_session_makes_no_session() {
    let mut rig = Rig::new();
    let client = p::OWN | 7;
    rig.server
        .bind_new(client, crate::tests_perm::user(1000, 100, &[]))
        .unwrap();
    assert_eq!(rig.server.test_sessions(client), 1);
    let stat = bytes(&|w| p::path_call(p::Method::Stat, b"/", w));
    rig.server.gone(&mut rig.fs, client);
    let reply = rig.server.handle(&mut rig.fs, client, 0, &stat);
    assert!(p::reply(reply.as_bytes()).is_err());
    assert!(rig.server.set_window(client, true).is_err());
    assert!(
        rig.server
            .bind(client, crate::tests_perm::user(1000, 100, &[]))
            .is_err()
    );
    assert_eq!(
        rig.server.test_sessions(client),
        0,
        "a session of an ended label"
    );
}

/// The parent of a path changes its mode after each of the first turns of a job, more often than
/// a walk is made again, and closes at last: the job is refused, whatever the walk read.
#[test]
fn a_parent_closed_after_the_last_walk_of_a_job_refuses_it() {
    let mut rig = Rig::new();
    let parent = deep(&mut rig, "");
    let file = format!("{parent}/f");
    rig.put(ROOT, file.as_bytes(), 0o666, b"");
    let job = bytes(&|w| p::path_call(p::Method::Stat, file.as_bytes(), w));
    let mut modes = [0o711, 0o755, 0o711, 0o700].into_iter();
    let mut turns = 0;
    cold(&mut rig);
    while rig.server.prewalk(&mut rig.fs, OTHER, &job, 0) == Prewalk::More {
        if let Some(mode) = modes.next() {
            rig.chmod(ROOT, parent.as_bytes(), mode).unwrap();
        }
        turns += 1;
        assert!(turns < 1000, "the walk does not end");
    }
    for mode in modes {
        rig.chmod(ROOT, parent.as_bytes(), mode).unwrap();
    }
    let reply = rig.server.handle(&mut rig.fs, OTHER, 0, &job);
    rig.server.prewalk_end(0);
    let code = u32::from_le_bytes(reply.as_bytes()[..4].try_into().unwrap());
    assert_eq!(code, p::ACCESS, "a directory of mode 0700 was searched");
}

/// A change of the access time of the parent of a rename's source, made between the turns of the
/// job: the touch of that directory writes the time the call set.
#[test]
fn an_access_time_set_between_the_turns_of_a_rename_stays() {
    let mut rig = Rig::new();
    dirs(&mut rig, &[("/u", 0o777)]);
    let far = deep(&mut rig, "");
    rig.put(ROOT, b"/u/f", 0o666, b"");
    let to = format!("{far}/g");
    let job = bytes(&|w| p::rename(b"/u/f", to.as_bytes(), w));
    let set = |rig: &mut Rig, time| {
        let times = p::TimeSpec::At(time);
        let call = bytes(&|w| p::utimens(b"/u", times, p::TimeSpec::Omit, w));
        let reply = rig.server.handle(&mut rig.fs, ROOT, 0, &call);
        assert_eq!(reply.as_bytes()[..4], [0; 4]);
    };
    let mut times = 0;
    cold(&mut rig);
    while rig.server.prewalk(&mut rig.fs, OTHER, &job, 0) == Prewalk::More {
        if times < 4 {
            times += 1;
            set(&mut rig, times);
        }
    }
    assert!(times > 0, "the job took one turn");
    let reply = rig.server.handle(&mut rig.fs, OTHER, 0, &job);
    rig.server.prewalk_end(0);
    assert_eq!(reply.as_bytes()[..4], [0; 4]);
    let mut raw = [0; ATTR_LEN];
    rig.fs.getattr(b"/u", ATTR_TYPE, &mut raw).unwrap();
    let atime = Attr::from_bytes(&raw).unwrap().atime;
    assert_eq!(atime, times, "the rename wrote the old access time");
}
