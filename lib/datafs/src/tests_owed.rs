// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the worker owes around a job (`server/owed.rs`): the short path of the choice of a lone job
//! may skip `leases_sweep`, `tails_start` and `pick` only when they would change nothing, and each
//! state that makes them matter (a lease, a tail, the chains of a walk in steps) turns it off.

use crate::server::Candidate;
use crate::tests_lease::fixture;
use proto_data as p;
use proto_data::Method;
use proto_wire::Writer;
use std::vec::Vec;

const A: u64 = 11;
const B: u64 = 12;

fn read_job(h: u32) -> Vec<u8> {
    let mut w = Writer::new();
    p::read(h, 10, &mut w).unwrap();
    w.as_bytes().to_vec()
}

/// What the full choice makes of the lone job `request` of `owner`: the job it runs and whether it parks it.
fn full_choice(
    fx: &mut crate::tests_lease::Fx,
    owner: u64,
    request: &[u8],
) -> (Option<usize>, u32) {
    let cands = [Candidate {
        id: 5,
        ticket: 1,
        owner,
        queued_at: 0,
        request,
    }];
    fx.rig.server.leases_sweep(&mut fx.rig.fs, &cands);
    fx.rig.server.tails_start(&mut fx.rig.fs, &cands);
    let pick = fx.rig.server.pick(&cands);
    (pick.run, pick.parked)
}

#[test]
fn a_lone_job_takes_the_short_path_when_nothing_can_hold_it_and_the_full_choice_agrees() {
    let mut fx = fixture();
    // The fixture wrote the file in parts: its tail may be left, a sync clears it.
    fx.rig.ok(A, |w| p::handle_call(Method::Fsync, fx.ha, w));
    assert!(fx.rig.server.selection_trivial());
    let job = read_job(fx.hb);
    assert_eq!(full_choice(&mut fx, B, &job), (Some(5), 0));
    assert!(
        fx.rig.server.selection_trivial(),
        "the full choice began nothing"
    );
}

#[test]
fn with_many_jobs_the_short_path_runs_the_oldest_ticket_as_the_full_choice_does() {
    let mut fx = fixture();
    fx.rig.ok(A, |w| p::handle_call(Method::Fsync, fx.ha, w));
    assert!(fx.rig.server.selection_trivial());
    let (young, old) = (read_job(fx.hb), read_job(fx.hc));
    let cands = [
        Candidate {
            id: 7,
            ticket: 9,
            owner: B,
            queued_at: 0,
            request: &young,
        },
        Candidate {
            id: 8,
            ticket: 4,
            owner: 13,
            queued_at: 0,
            request: &old,
        },
    ];
    fx.rig.server.leases_sweep(&mut fx.rig.fs, &cands);
    fx.rig.server.tails_start(&mut fx.rig.fs, &cands);
    let pick = fx.rig.server.pick(&cands);
    assert_eq!((pick.run, pick.parked), (Some(8), 0));
}

#[test]
fn a_held_lease_turns_the_short_path_off_until_it_ends() {
    let mut fx = fixture();
    fx.rig.ok(A, |w| p::handle_call(Method::Fsync, fx.ha, w));
    assert!(fx.rig.server.selection_trivial());
    let lease = fx.write_lease(A, fx.ha);
    assert!(
        !fx.rig.server.selection_trivial(),
        "a job of the file waits for the lease, which only `pick` sees"
    );
    // The job that the lease holds back is parked by the full choice.
    let job = read_job(fx.hb);
    assert_eq!(full_choice(&mut fx, B, &job).0, None);
    // The last part ends the lease and the short path is on again.
    fx.part(A, Method::PwriteFrom, fx.ha, 50, lease, false)
        .unwrap();
    assert_eq!(fx.rig.server.lease_count(), 0);
    fx.rig.ok(A, |w| p::handle_call(Method::Fsync, fx.ha, w));
    assert!(fx.rig.server.selection_trivial());
}

#[test]
fn a_node_that_may_hold_a_tail_turns_the_short_path_off_until_it_is_synced() {
    let mut fx = fixture();
    fx.rig.ok(A, |w| p::handle_call(Method::Fsync, fx.ha, w));
    assert!(fx.rig.server.selection_trivial());
    // A write in the middle of the file leaves the bytes past it to the next flush.
    fx.rig.write(A, fx.ha, b"mid").unwrap();
    assert!(
        !fx.rig.server.selection_trivial(),
        "a job that flushes the node waits for the copy, which `tails_start` begins"
    );
    fx.rig.ok(A, |w| p::handle_call(Method::Fsync, fx.ha, w));
    assert!(fx.rig.server.selection_trivial());
}

#[test]
fn the_owner_of_the_chains_of_a_walk_in_steps_turns_the_short_path_off() {
    let mut fx = fixture();
    fx.rig.ok(A, |w| p::handle_call(Method::Fsync, fx.ha, w));
    fx.rig.server.test_own_chains(Some(3));
    assert!(
        !fx.rig.server.selection_trivial(),
        "a job with a deep path waits while another owns the chains"
    );
    fx.rig.server.test_own_chains(None);
    assert!(fx.rig.server.selection_trivial());
}

fn quiet_fixture() -> crate::tests_lease::Fx {
    let mut fx = fixture();
    fx.rig.ok(A, |w| p::handle_call(Method::Fsync, fx.ha, w));
    // The jobs of the fixture were not quiet: the worker finds nothing and settles.
    fx.rig.server.note_job(false);
    assert!(fx.rig.server.work_owed(&fx.rig.fs));
    fx.rig.server.work_settled();
    // The numbers of the leases of the fixture were published.
    fx.rig.server.lease_numbers(&mut [0u32; p::LEASES]);
    fx
}

#[test]
fn nothing_is_owed_after_quiet_jobs_on_a_quiet_service() {
    let mut fx = quiet_fixture();
    assert!(!fx.rig.server.work_owed(&fx.rig.fs));
    assert!(!fx.rig.server.leases_owed());
    fx.rig.server.note_job(true);
    assert!(!fx.rig.server.work_owed(&fx.rig.fs));
}

#[test]
fn a_job_that_may_change_the_volume_owes_the_work_after_it_until_the_worker_settles() {
    let mut fx = quiet_fixture();
    fx.rig.server.note_job(false);
    assert!(
        fx.rig.server.work_owed(&fx.rig.fs),
        "the window may have moved"
    );
    fx.rig.server.work_settled();
    assert!(!fx.rig.server.work_owed(&fx.rig.fs));
}

#[test]
fn a_tail_a_walk_and_a_walk_owed_each_owe_the_work_after_a_quiet_job() {
    // A tail: a write in the middle left bytes past it.
    let mut fx = quiet_fixture();
    fx.rig.write(A, fx.ha, b"mid").unwrap();
    fx.rig.server.work_settled();
    fx.rig.server.note_job(true);
    assert!(
        fx.rig.server.work_owed(&fx.rig.fs),
        "a copy of a tail may be left"
    );
    fx.rig.ok(A, |w| p::handle_call(Method::Fsync, fx.ha, w));
    fx.rig.server.work_settled();
    assert!(!fx.rig.server.work_owed(&fx.rig.fs));
    // A walk of the volume at the mount.
    fx.rig.server.set_walking(true);
    assert!(fx.rig.server.work_owed(&fx.rig.fs));
    fx.rig.server.set_walking(false);
    assert!(!fx.rig.server.work_owed(&fx.rig.fs));
    // A walk a client waits for.
    fx.rig.server.owe_walk();
    assert!(fx.rig.server.work_owed(&fx.rig.fs));
    fx.rig.server.owed_walk(&mut fx.rig.fs);
    // A walk beside the changes that runs.
    fx.rig.server.begin_live_walk(&mut fx.rig.fs);
    assert!(fx.rig.fs.walk_info().active);
    fx.rig.server.work_settled();
    assert!(
        fx.rig.server.work_owed(&fx.rig.fs),
        "a step of the walk is due"
    );
}

#[test]
fn the_leases_are_owed_while_held_and_once_more_after_the_last_ends() {
    let mut fx = quiet_fixture();
    assert!(!fx.rig.server.leases_owed());
    let lease = fx.write_lease(A, fx.ha);
    assert!(fx.rig.server.leases_owed(), "the gap starts at the answer");
    fx.rig.server.leases_stamp(fx.now);
    let mut live = [0u32; p::LEASES];
    fx.rig.server.lease_numbers(&mut live);
    assert!(live.iter().any(|n| *n != 0));
    assert!(fx.rig.server.leases_owed(), "a lease is still held");
    fx.part(A, Method::PwriteFrom, fx.ha, 50, lease, false)
        .unwrap();
    assert_eq!(fx.rig.server.lease_count(), 0);
    assert!(
        fx.rig.server.leases_owed(),
        "the request thread still has the number of the ended lease"
    );
    fx.rig.server.lease_numbers(&mut live);
    assert!(live.iter().all(|n| *n == 0));
    assert!(!fx.rig.server.leases_owed());
}

#[test]
fn only_reads_seeks_and_stats_are_quiet() {
    let req = |build: &dyn Fn(&mut Writer) -> Result<(), proto_wire::Status>| {
        let mut w = Writer::new();
        build(&mut w).unwrap();
        w.as_bytes().to_vec()
    };
    assert!(crate::server::quiet_request(&req(&|w| p::read(1, 10, w))));
    assert!(crate::server::quiet_request(&req(&|w| p::pread(
        1, 10, 0, w
    ))));
    assert!(!crate::server::quiet_request(&req(&|w| p::write(
        1, b"x", w
    ))));
    assert!(!crate::server::quiet_request(&req(&|w| p::handle_call(
        Method::Close,
        1,
        w
    ))));
    assert!(!crate::server::quiet_request(&[]));
}
