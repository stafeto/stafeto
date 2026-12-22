// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! One test for each rule of `admit.rs`.

use super::admit::{self, Admit};
use super::*;

const OWN: Ip = [10, 0, 2, 15];
const MAC: [u8; 6] = [2; 6];

fn from(n: u32) -> Endpoint {
    Endpoint {
        ip: [198, 51, (n >> 8) as u8, n as u8],
        port: 40000,
        mac: [4; 6],
    }
}
fn tunnel() -> (Tunnel, Peer, ChaCha20Rng) {
    let mut f = [0; 111];
    f[..4].copy_from_slice(b"WGD1");
    f[4..36].fill(2);
    f[36..41].copy_from_slice(&[10, 0, 2, 0, 24]);
    f[41..43].copy_from_slice(&1420u16.to_be_bytes());
    let peer = Peer::new([1; 32], Responder::new([2; 32]).public(), [0; 32]);
    f[43..75].copy_from_slice(&peer.public());
    f[75..79].copy_from_slice(&[192, 0, 2, 1]);
    (
        Tunnel::new(&f, [3; 32], OWN, MAC, 64512).unwrap(),
        peer,
        ChaCha20Rng::from_seed([9; 32]),
    )
}
fn clock(ns: u64) -> Clock {
    Clock::from_sample(ns)
}
/// An initiation with a right MAC1 from a key the service does not know.
fn stranger(t: &Tunnel, k: u8, rng: &mut ChaCha20Rng) -> (Peer, [u8; 148]) {
    let mut p = Peer::new([k; 32], t.listener.public(), [0; 32]);
    let m = p.initiate(1000 + u32::from(k), [k; 12], 0, rng).unwrap();
    (p, m)
}
/// Makes the service loaded at `ns`: two initiations with a right MAC1 and no proof. Returns
/// the time 15 ms later, when the window has rolled once, the service still counts as loaded
/// and the credit has refilled to what cookies may draw on.
fn load(t: &mut Tunnel, ns: u64, rng: &mut ChaCha20Rng) -> u64 {
    for k in 10..12 {
        let (_, m) = stranger(t, k, rng);
        assert_eq!(t.admit(clock(ns), &m, from(1)), Admit::Heavy);
    }
    ns + 15_000_000
}
/// A proven initiation of `p` from `at`: asks for a cookie while loaded, then answers it.
fn proven(
    t: &mut Tunnel,
    p: &mut Peer,
    at: Endpoint,
    ns: u64,
    index: u32,
    rng: &mut ChaCha20Rng,
) -> [u8; 148] {
    let first = p.initiate(index, [index as u8; 12], 0, rng).unwrap();
    let mut out = [0; 128];
    let n = t.handshake(clock(ns), &first, at, &mut out).unwrap();
    assert_eq!(n, 64);
    p.accept_cookie(out[..64].try_into().unwrap(), 0).unwrap();
    p.initiate(index + 1, [index as u8 + 1; 12], 0, rng)
        .unwrap()
}

#[test]
fn garbage_is_dropped_before_anything_is_counted() {
    let (mut t, mut honest, mut rng) = tunnel();
    let before = t.adm.counters();
    let mut garbage = [0u8; 148];
    for i in 0..10_000u32 {
        rng.fill_bytes(&mut garbage[4..]);
        garbage[0] = 1;
        // The nonzero MAC2 field would draw on the proof slots if MAC1 did not stop it.
        garbage[140] = 1;
        assert_eq!(t.admit(clock(1_000), &garbage, from(i)), Admit::Drop);
    }
    assert_eq!(t.adm.counters(), before);
    // An honest initiation in the same window, from a source the flood also used, passes.
    let m = honest.initiate(1, [1; 12], 0, &mut rng).unwrap();
    let mut out = [0; 128];
    assert_eq!(t.handshake(clock(1_000), &m, from(5), &mut out), Some(92));
}

#[test]
fn a_loaded_service_answers_a_right_mac1_without_a_proof_with_a_cookie_and_nothing_more() {
    let (mut t, _, mut rng) = tunnel();
    let ns = load(&mut t, 0, &mut rng);
    let (_, m) = stranger(&t, 20, &mut rng);
    t.adm.tick(ns);
    let credit = t.adm.credit();
    assert_eq!(t.admit(clock(ns), &m, from(2)), Admit::Cookie);
    assert_eq!(t.adm.credit(), credit - admit::COST_COOKIE);
    let mut out = [0; 128];
    let (mut p, m) = stranger(&t, 21, &mut rng);
    assert_eq!(t.handshake(clock(ns), &m, from(3), &mut out), Some(64));
    assert!(p.accept_cookie(out[..64].try_into().unwrap(), 0).is_ok());
}

#[test]
fn a_proven_source_has_a_bucket_of_its_own_address() {
    let (mut t, mut honest, mut rng) = tunnel();
    let ns = load(&mut t, 0, &mut rng);
    let at = from(7);
    let second = proven(&mut t, &mut honest, at, ns, 40, &mut rng);
    // The burst is five heavy passes; the sixth in the same millisecond is dropped, and
    // another address is untouched.
    let mut passes = 0;
    for _ in 0..8 {
        if t.admit(clock(ns), &second, at) == Admit::Heavy {
            passes += 1;
        }
        t.adm.refill_for_test();
    }
    assert_eq!(passes, 5);
    let (mut other, _) = stranger(&t, 30, &mut rng);
    let theirs = proven(&mut t, &mut other, from(8), ns, 60, &mut rng);
    assert_eq!(t.admit(clock(ns), &theirs, from(8)), Admit::Heavy);
}

#[test]
fn cycling_the_table_does_not_hurt_a_proven_source() {
    let (mut t, mut honest, mut rng) = tunnel();
    let ns = load(&mut t, 0, &mut rng);
    let at = from(7);
    let second = proven(&mut t, &mut honest, at, ns, 40, &mut rng);
    // Ten thousand other addresses pass through the table, and a thousand forged proofs
    // claim the honest address: neither spends from its bucket.
    let (_, m) = stranger(&t, 40, &mut rng);
    for i in 0..10_000u32 {
        t.admit(clock(ns + 1_000), &m, from(1_000 + i));
    }
    let mut forged = m;
    forged[140] = 1;
    for _ in 0..1_000 {
        t.admit(clock(ns + 1_000), &forged, at);
    }
    // A later window: the proven address still has its full burst.
    assert_eq!(t.admit(clock(ns + 50_000_000), &second, at), Admit::Heavy);
}

#[test]
fn the_shared_credit_bounds_the_heavy_passes_of_proven_sources() {
    let (mut t, _, mut rng) = tunnel();
    // Twenty sources prove their addresses, each in a quiet moment of its own.
    let mut proofs = [[0u8; 148]; 20];
    for i in 0..20u32 {
        let ns = u64::from(i) * 1_000_000_000;
        let later = load(&mut t, ns, &mut rng);
        let (mut p, _) = stranger(&t, 50 + i as u8, &mut rng);
        proofs[i as usize] = proven(&mut t, &mut p, from(100 + i), later, 200 + 2 * i, &mut rng);
    }
    // Then all twenty come at once, after the credit has refilled to its most.
    let ns = 30_000_000_000;
    let heavy = (0..20u32)
        .filter(|&i| t.admit(clock(ns), &proofs[i as usize], from(100 + i)) == Admit::Heavy)
        .count();
    assert_eq!(heavy as u64, admit::CREDIT_MAX / admit::COST_IDENTIFY);
}

#[test]
fn cookie_replies_are_bounded_per_source_and_by_the_credit() {
    let (mut t, _, mut rng) = tunnel();
    let ns = load(&mut t, 0, &mut rng);
    let (_, m) = stranger(&t, 60, &mut rng);
    let one = (0..10)
        .filter(|_| t.admit(clock(ns), &m, from(9)) == Admit::Cookie)
        .count();
    assert_eq!(one, 2);
    let many = (0..5_000u32)
        .filter(|i| t.admit(clock(ns), &m, from(2_000 + i)) == Admit::Cookie)
        .count();
    let most = (admit::COOKIE_ROOM / admit::COST_COOKIE) as usize;
    assert!(many > 0 && many <= most, "{many} cookies, at most {most}");
    // They leave the credit of one whole honest handshake.
    assert!(t.adm.credit() >= admit::COST_IDENTIFY + admit::COST_COMPLETE);
}

#[test]
fn a_replay_is_refused_before_the_curve_operations_and_changes_nothing() {
    let (mut t, mut honest, mut rng) = tunnel();
    let m = honest.initiate(1, [1; 12], 0, &mut rng).unwrap();
    let mut out = [0; 128];
    assert_eq!(t.handshake(clock(0), &m, from(1), &mut out), Some(92));
    let credit = t.adm.credit();
    // A replay later: identify (one curve operation) and the timestamp check refuse it, and
    // the second part of the cost is not spent.
    assert_eq!(t.handshake(clock(60_000_000), &m, from(1), &mut out), None);
    let spent = credit + 60_000_000 * admit::SHARE_PERCENT * admit::SPEEDUP / 100;
    assert_eq!(
        t.adm.credit(),
        spent.min(admit::CREDIT_MAX) - admit::COST_IDENTIFY
    );
}

#[test]
fn the_worst_case_fits_the_shake_budget() {
    let row = levels::WGD_SHAKE.budget();
    assert_eq!(row.t_ns, admit::WINDOW_NS);
    // What one window can spend, in work of the reference core: the credit held at its start and
    // the refill during it. On a core `SPEEDUP` times faster that many real nanoseconds is
    // spent, and that is the most work the shake class does in one period of its budget.
    let refill = admit::WINDOW_NS * admit::SHARE_PERCENT * admit::SPEEDUP / 100;
    let worst = (admit::CREDIT_MAX + refill) / admit::SPEEDUP;
    assert!(
        worst <= row.c_ns,
        "a window may spend {worst} ns of the CPU, the budget is {} ns",
        row.c_ns
    );
    // One honest handshake is in the credit, the long-run share is the share of the CPU and
    // the refill is the share of the period.
    const { assert!(admit::COST_IDENTIFY + admit::COST_COMPLETE <= admit::CREDIT_MAX) };
    assert_eq!(
        refill / admit::SPEEDUP,
        admit::WINDOW_NS * admit::SHARE_PERCENT / 100
    );
    assert!(admit::SHARE_PERCENT * row.t_ns / 100 < row.c_ns);
    // On the reference core itself (speed 1) the same window needs more than the budget: one
    // honest handshake overruns it. The test says so, so that the factor is not forgotten.
    assert!(admit::CREDIT_MAX + refill / admit::SPEEDUP > row.c_ns);
    // A worst-case window by simulation: every admission step at its dearest.
    let (mut t, _, mut rng) = tunnel();
    let mut spent = 0;
    for step in 0..1_000u64 {
        let ns = step * 1_000;
        let before = t.adm.credit();
        let (_, m) = stranger(&t, 70, &mut rng);
        for src in 0..40 {
            t.admit(clock(ns), &m, from(src + 5_000 * (step as u32 % 7)));
        }
        spent += before.saturating_sub(t.adm.credit());
        if ns >= admit::WINDOW_NS - 1_000 {
            break;
        }
    }
    assert!(
        spent / admit::SPEEDUP <= row.c_ns,
        "simulated {spent} units of work against {} ns",
        row.c_ns
    );
}

#[test]
fn a_source_that_forges_proofs_uses_up_its_own_bucket_before_the_shared_slots() {
    let (mut t, mut honest, mut rng) = tunnel();
    let ns = load(&mut t, 0, &mut rng);
    let (_, m) = stranger(&t, 80, &mut rng);
    let mut forged = m;
    forged[140] = 1;
    // One source forging thousands of proofs is stopped at its burst of eight, so the slots of
    // the window are left to others and an honest proven source passes in the same window.
    let at = from(11);
    let second = proven(&mut t, &mut honest, at, ns, 90, &mut rng);
    for _ in 0..5_000 {
        t.admit(clock(ns), &forged, from(12));
    }
    assert!(t.adm.counters().1 <= 8 + 1);
    assert_eq!(t.admit(clock(ns), &second, at), Admit::Heavy);
}
