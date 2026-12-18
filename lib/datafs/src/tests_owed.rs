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
