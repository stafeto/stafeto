// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! One test for each rule of `admit.rs`.

use super::admit::{self, Admit};
use super::*;
extern crate std;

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
/// the time 15 ms later, when the window has rolled once and the service still counts as
/// loaded.
fn load(t: &mut Tunnel, ns: u64, rng: &mut ChaCha20Rng) -> u64 {
    for k in 10..12 {
        let (_, m) = stranger(t, k, rng);
        t.admit(clock(ns), &m, from(1));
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

const MS: u64 = 1_000_000;

#[test]
fn garbage_is_dropped_before_anything_is_counted() {
    let (mut t, mut honest, mut rng) = tunnel();
    let before = t.adm.counters();
    let mut garbage = [0u8; 148];
    for i in 0..10_000u32 {
        rng.fill_bytes(&mut garbage[4..]);
        garbage[0] = 1;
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
    let (cookies, open, fresh, finish) = (
        t.adm.cookie_credit(),
        t.adm.open_credit(),
        t.adm.fresh_credit(),
        t.adm.finish_credit(),
    );
    assert_eq!(t.admit(clock(ns), &m, from(2)), Admit::Cookie);
    assert_eq!(t.adm.cookie_credit(), cookies - admit::COST_COOKIE);
    assert_eq!(
        (
            t.adm.open_credit(),
            t.adm.fresh_credit(),
            t.adm.finish_credit()
        ),
        (open, fresh, finish)
    );
    let mut out = [0; 128];
    let (mut p, m) = stranger(&t, 21, &mut rng);
    assert_eq!(t.handshake(clock(ns), &m, from(3), &mut out), Some(64));
    assert!(p.accept_cookie(out[..64].try_into().unwrap(), 0).is_ok());
}

#[test]
fn unproven_frames_write_no_state_of_their_address() {
    let (mut t, _, mut rng) = tunnel();
    let ns = load(&mut t, 0, &mut rng);
    let (_, m) = stranger(&t, 40, &mut rng);
    let mut forged = m;
    forged[140] = 1;
    for i in 0..10_000u32 {
        t.admit(clock(ns), &m, from(1_000 + i));
        t.admit(clock(ns), &forged, from(20_000 + i));
    }
    assert_eq!(t.adm.sources_in_use(), 0);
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
fn the_pools_bound_the_heavy_passes_of_proven_sources() {
    let (mut t, _, mut rng) = tunnel();
    let mut proofs = [[0u8; 148]; 20];
    for i in 0..20u32 {
        let ns = u64::from(i) * 1_000_000_000;
        let later = load(&mut t, ns, &mut rng);
        let (mut p, _) = stranger(&t, 50 + i as u8, &mut rng);
        proofs[i as usize] = proven(&mut t, &mut p, from(100 + i), later, 200 + 2 * i, &mut rng);
    }
    // Then all twenty come at once, after the pools have refilled to their most.
    let ns = 30_000_000_000;
    let heavy = (0..20u32)
        .filter(|&i| t.admit(clock(ns), &proofs[i as usize], from(100 + i)) == Admit::Heavy)
        .count();
    // The fresh pool pays one first pass and the open pool one more.
    assert_eq!(
        heavy as u64,
        admit::FRESH_MAX / admit::COST_IDENTIFY + admit::OPEN_MAX / admit::COST_IDENTIFY
    );
}

#[test]
fn cookie_replies_are_bounded_by_their_pool() {
    let (mut t, _, mut rng) = tunnel();
    let ns = load(&mut t, 0, &mut rng);
    let (_, m) = stranger(&t, 60, &mut rng);
    let many = (0..5_000u32)
        .filter(|i| t.admit(clock(ns), &m, from(2_000 + i)) == Admit::Cookie)
        .count();
    let most = ((admit::COOKIE_MAX + admit::COOKIE_SHARE * admit::SPEEDUP * 15 * MS / 10_000)
        / admit::COST_COOKIE) as usize;
    assert!(many > 0 && many <= most, "{many} cookies, at most {most}");
    // The pools of heavy passes and completions are untouched by them.
    assert_eq!(t.adm.finish_credit(), admit::FINISH_MAX);
    assert_eq!(t.adm.open_credit(), admit::OPEN_MAX);
}

#[test]
fn a_replay_is_refused_before_the_curve_operations_and_changes_nothing() {
    let (mut t, mut honest, mut rng) = tunnel();
    let m = honest.initiate(1, [1; 12], 0, &mut rng).unwrap();
    let mut out = [0; 128];
    assert_eq!(t.handshake(clock(0), &m, from(1), &mut out), Some(92));
    let finish = t.adm.finish_credit();
    assert_eq!(finish, admit::FINISH_MAX - admit::COST_COMPLETE);
    // A replay later: identify (one curve operation) and the timestamp check refuse it, and
    // the completion pool is not charged.
    assert_eq!(t.handshake(clock(60 * MS), &m, from(1), &mut out), None);
    let refilled =
        (finish + 60 * MS * admit::FINISH_SHARE * admit::SPEEDUP / 10_000).min(admit::FINISH_MAX);
    assert_eq!(t.adm.finish_credit(), refilled);
}

#[test]
fn the_worst_case_fits_the_shake_budget() {
    let row = levels::WGD_SHAKE.budget();
    assert_eq!(row.t_ns, admit::WINDOW_NS);
    // What one window can spend, in work of the reference core: what the pools hold at its
    // start and what they refill during it. On a core `SPEEDUP` times faster that many real
    // nanoseconds is spent, and that is the most the shake class does in one budget period.
    let shares = admit::COOKIE_SHARE + admit::OPEN_SHARE + admit::FRESH_SHARE + admit::FINISH_SHARE;
    let refill = admit::WINDOW_NS * shares * admit::SPEEDUP / 10_000;
    let held = admit::COOKIE_MAX + admit::OPEN_MAX + admit::FRESH_MAX + admit::FINISH_MAX;
    let worst = (held + refill) / admit::SPEEDUP;
    assert!(
        worst <= row.c_ns,
        "a window may spend {worst} ns of the CPU, the budget is {} ns",
        row.c_ns
    );
    // The long-run share is the sum of the shares and stays under the budget.
    assert!(shares * row.t_ns / 10_000 < row.c_ns);
    // One honest handshake is held, finish and all.
    const { assert!(admit::FRESH_MAX >= admit::COST_IDENTIFY) };
    const { assert!(admit::FINISH_MAX >= admit::COST_COMPLETE) };
    // A worst-case window by simulation: every step at its dearest, from many addresses.
    let (mut t, _, mut rng) = tunnel();
    let mut spent = 0;
    let mut last = t.adm.counters();
    for step in 0..1_000u64 {
        let ns = step * 1_000;
        let (_, m) = stranger(&t, 70, &mut rng);
        for src in 0..40 {
            t.admit(clock(ns), &m, from(src + 5_000 * (step as u32 % 7)));
        }
        let now = t.adm.counters();
        spent += (last.1 + last.2 + last.3).saturating_sub(now.1 + now.2 + now.3);
        last = now;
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
fn the_load_is_held_for_a_second_after_its_last_sign() {
    let (mut t, _, mut rng) = tunnel();
    load(&mut t, 0, &mut rng);
    let (_, m) = stranger(&t, 90, &mut rng);
    // One frame in a window, 500 ms later: still loaded, a cookie. More than a second after
    // the last sign: quiet again, and the frame goes through.
    assert_eq!(t.admit(clock(15 * MS), &m, from(3)), Admit::Cookie);
    assert_eq!(t.admit(clock(500 * MS), &m, from(4)), Admit::Cookie);
    assert_eq!(t.admit(clock(1_100 * MS), &m, from(5)), Admit::Heavy);
}

#[test]
fn fractions_of_a_millisecond_are_kept() {
    let (mut a, _, _) = tunnel();
    let (mut b, _, _) = tunnel();
    for t in [&mut a, &mut b] {
        t.adm.drain_for_test();
    }
    for i in 1..=3_000u64 {
        a.adm.tick(i * 1_000);
    }
    b.adm.tick(3_000_000);
    assert_eq!(a.adm.counters(), b.adm.counters());
    assert!(a.adm.open_credit() > 0);
    // The bucket of a proven address refills by whole nanoseconds too: 20 a second, one token
    // in 50 ms, reached in steps of one microsecond or in one.
    let ip = [198, 51, 100, 9];
    for t in [&mut a, &mut b] {
        t.adm.empty_bucket_for_test(ip, 1_000);
    }
    for i in 1..=50_000u64 {
        a.adm.bucket_for_test(ip, 1_000 + i * 1_000);
    }
    assert_eq!(a.adm.bucket_for_test(ip, 50_001_000), 1_000);
    assert_eq!(b.adm.bucket_for_test(ip, 50_001_000), 1_000);
}

#[test]
fn an_initiation_padded_at_layer_two_is_an_initiation() {
    let (_, mut honest, mut rng) = tunnel();
    let m = honest.initiate(1, [1; 12], 0, &mut rng).unwrap();
    let mut frame = [0u8; 1514];
    frame[42..42 + 148].copy_from_slice(&m);
    let n = encapsulate(
        &mut frame,
        [4; 6],
        [203, 0, 113, 5],
        Endpoint {
            mac: MAC,
            ip: OWN,
            port: PORT,
        },
        148,
    );
    frame[34..36].copy_from_slice(&40000u16.to_be_bytes());
    nat::checksums(&mut frame[14..n]);
    // Six bytes of padding after the IP length, as an Ethernet minimum or a driver adds them.
    for pad in [0usize, 6, 60] {
        let (mut t, _, _) = tunnel();
        assert!(Tunnel::is_handshake(&frame[..n + pad]), "pad {pad}");
        let mut out = [0; 1514];
        assert!(t.receive_data(0, &mut frame[..n + pad], &mut out).is_none());
        assert_eq!(t.admit_frame(0, &mut frame[..n + pad]), Admit::Heavy);
    }
}

// ---- an honest handshake beside floods ----

/// The honest peer's proven initiation from `at` at `secs`, the cookie made directly.
fn honest_proof(
    t: &mut Tunnel,
    honest: &mut Peer,
    rng: &mut ChaCha20Rng,
    n: &mut u32,
    at: Endpoint,
    secs: u64,
) -> [u8; 148] {
    let mut next = |honest: &mut Peer, rng: &mut ChaCha20Rng| {
        *n += 1;
        let mut ts = [0u8; 12];
        ts[..4].copy_from_slice(&n.to_be_bytes());
        honest.initiate(*n, ts, 0, rng).unwrap()
    };
    let first = next(honest, rng);
    let c = t.jar.reply(&first, &Tunnel::source(at), secs, rng).unwrap();
    honest.accept_cookie(c, 0).unwrap();
    next(honest, rng)
}

/// Runs `flood` (one frame at each of its times) with an honest proven handshake every `gap`
/// from `honest_at`; returns the handshakes that completed and the tries.
fn beside(
    seconds: u64,
    gap: u64,
    honest_at: Endpoint,
    mut flood: impl FnMut(&mut Tunnel, &mut ChaCha20Rng, u64) -> u64,
) -> (u32, u32) {
    let (mut t, mut honest, mut rng) = tunnel();
    let (mut ok, mut tries, mut n) = (0, 0, 0);
    let (mut ns, mut next, mut out) = (0u64, 300 * MS, [0u8; 128]);
    while ns < seconds * 1_000 * MS {
        ns += flood(&mut t, &mut rng, ns);
        if ns >= next {
            let m = honest_proof(
                &mut t,
                &mut honest,
                &mut rng,
                &mut n,
                honest_at,
                ns / 1_000_000_000,
            );
            tries += 1;
            if t.handshake(clock(ns), &m, honest_at, &mut out) == Some(92) {
                ok += 1;
            }
            next += gap + 1_234;
        }
    }
    (ok, tries)
}

/// Eight real addresses at 20 frames a second each, with proofs the tunnel accepts, and an
/// honest proven handshake every `gap`.
fn eight_real_addresses(gap: u64, seconds: u64) -> (u32, u32) {
    let (mut t, mut honest, mut rng) = tunnel();
    let mut proofs = std::vec::Vec::new();
    for i in 0..8u32 {
        let at = from(500 + i);
        let mut p = Peer::new([40 + i as u8; 32], t.listener.public(), [0; 32]);
        let first = p.initiate(1, [1; 12], 0, &mut rng).unwrap();
        let c = t
            .jar
            .reply(&first, &Tunnel::source(at), 0, &mut rng)
            .unwrap();
        p.accept_cookie(c, 0).unwrap();
        proofs.push((at, p.initiate(2, [2; 12], 0, &mut rng).unwrap()));
    }
    let (mut ok, mut tries, mut n, mut i) = (0, 0, 0u32, 0usize);
    let (mut ns, mut next, mut out) = (0u64, 300 * MS, [0u8; 128]);
    while ns < seconds * 1_000 * MS {
        let (at, m) = &proofs[i % 8];
        t.admit(clock(ns), m, *at);
        i += 1;
        ns += 1_000 * MS / 160;
        if ns >= next {
            let m = honest_proof(
                &mut t,
                &mut honest,
                &mut rng,
                &mut n,
                from(7),
                ns / 1_000_000_000,
            );
            tries += 1;
            if t.handshake(clock(ns), &m, from(7), &mut out) == Some(92) {
                ok += 1;
            }
            next += gap + 1_234;
        }
    }
    (ok, tries)
}

#[test]
fn eight_real_addresses_at_twenty_frames_a_second_leave_an_honest_peer_its_handshakes() {
    // The honest peer retries as WireGuard does, seconds apart.
    let (ok, tries) = eight_real_addresses(1_100 * MS, 60);
    assert!(ok * 10 >= tries * 9, "{ok} of {tries}");
}

#[test]
fn an_honest_peer_that_retries_in_tenths_of_a_second_completes_at_the_pace_of_the_gap() {
    // Retrying every 97 ms it is no longer a quiet address and shares the pool of heavy passes
    // with the eight; a configured peer completes one handshake in 500 ms at most, and does.
    let (ok, tries) = eight_real_addresses(97 * MS, 20);
    assert!(ok >= 25 && tries > 150, "{ok} of {tries}");
}

#[test]
fn a_forged_mac2_on_the_honest_address_leaves_its_handshakes() {
    let (_, m0) = {
        let (t, _, mut r) = tunnel();
        stranger(&t, 80, &mut r)
    };
    let mut forged = m0;
    forged[140] = 1;
    let spoofed = Endpoint { port: 1, ..from(7) };
    let (ok, tries) = beside(10, 1_100 * MS, from(7), |t, _, ns| {
        t.admit(clock(ns), &forged, spoofed);
        MS
    });
    assert!(ok * 10 >= tries * 9, "{ok} of {tries}");
}

#[test]
fn spoofing_the_honest_address_without_a_mac2_leaves_it_an_answer() {
    let (mut t0, _, mut r0) = tunnel();
    let (_, m0) = stranger(&t0, 80, &mut r0);
    let _ = &mut t0;
    let spoofed = Endpoint { port: 1, ..from(7) };
    let (mut t, mut honest, mut rng) = tunnel();
    let (mut answered, mut tries) = (0, 0);
    let (mut ns, mut next, mut out, mut n) = (0u64, 500 * MS, [0u8; 128], 0u32);
    while ns < 20_000 * MS {
        t.admit(clock(ns), &m0, spoofed);
        ns += MS;
        if ns >= next {
            n += 1;
            let mut ts = [0u8; 12];
            ts[..4].copy_from_slice(&n.to_be_bytes());
            let m = honest.initiate(n, ts, 0, &mut rng).unwrap();
            tries += 1;
            if t.handshake(clock(ns), &m, from(7), &mut out).is_some() {
                answered += 1;
            }
            next += 97 * MS + 123_457;
        }
    }
    assert!(answered * 10 >= tries * 9, "{answered} of {tries}");
}

#[test]
fn forged_proofs_from_random_addresses_leave_an_honest_handshake() {
    let (t0, _, mut r0) = tunnel();
    let (_, m0) = stranger(&t0, 80, &mut r0);
    let mut forged = m0;
    forged[140] = 1;
    let mut i = 0u32;
    let (ok, tries) = beside(3, 1_100 * MS, from(7), |t, _, ns| {
        i = i.wrapping_add(7919);
        let ep = Endpoint {
            ip: (0x0b00_0000 | (i & 0xff_ffff)).to_be_bytes(),
            ..from(0)
        };
        t.admit(clock(ns), &forged, ep);
        1_000 * MS / 10_000
    });
    assert!(ok * 10 >= tries * 9, "{ok} of {tries}");
}

#[test]
fn the_last_address_of_a_configured_peer_has_cookies_of_its_own() {
    let (mut t, mut honest, mut rng) = tunnel();
    let at = from(7);
    t.clients[0].as_mut().unwrap().endpoint = Some(at);
    let ns = load(&mut t, 0, &mut rng);
    // Other addresses use up the open pool of cookies.
    let (_, m) = stranger(&t, 60, &mut rng);
    for i in 0..5_000u32 {
        t.admit(clock(ns), &m, from(2_000 + i));
    }
    assert_eq!(t.admit(clock(ns), &m, from(9_999)), Admit::Drop);
    // The peer's address still gets its cookie.
    let first = honest.initiate(1, [1; 12], 0, &mut rng).unwrap();
    assert_eq!(t.admit(clock(ns), &first, at), Admit::Cookie);
}

#[test]
fn an_identified_peer_completes_when_floods_have_used_up_the_other_pools() {
    let (mut t, mut honest, mut rng) = tunnel();
    let ns = load(&mut t, 0, &mut rng);
    let (_, m) = stranger(&t, 60, &mut rng);
    for i in 0..5_000u32 {
        t.admit(clock(ns), &m, from(2_000 + i));
    }
    assert_eq!(t.adm.finish_credit(), admit::FINISH_MAX);
    // Heavy passes of the address in use are gone too; the peer's first pass and its completion
    // have pools of their own.
    t.adm.set_open_for_test(0);
    let first = honest.initiate(1, [1; 12], 0, &mut rng).unwrap();
    let c = t
        .jar
        .reply(&first, &Tunnel::source(from(7)), 0, &mut rng)
        .unwrap();
    honest.accept_cookie(c, 0).unwrap();
    let second = honest.initiate(2, [2; 12], 0, &mut rng).unwrap();
    let mut out = [0; 128];
    assert_eq!(t.handshake(clock(ns), &second, from(7), &mut out), Some(92));
}

#[test]
fn one_spoofed_frame_a_little_over_every_ten_milliseconds_is_load() {
    let (mut t, mut honest, mut rng) = tunnel();
    let (_, m) = stranger(&t, 80, &mut rng);
    let (mut heavy, mut frames, mut ns) = (0, 0, 0u64);
    while ns < 5_000 * MS {
        frames += 1;
        if t.admit(clock(ns), &m, from(1_000 + frames % 5_000)) == Admit::Heavy {
            heavy += 1;
        }
        ns += 10 * MS + 1_000;
    }
    // The first frames only: after that every frame is counted before the test and the service
    // stays loaded.
    assert!(heavy <= 1, "{heavy} heavy passes in {frames} frames");
    // An honest unproven frame in that state is answered with a cookie.
    let first = honest.initiate(1, [1; 12], 0, &mut rng).unwrap();
    assert_eq!(t.admit(clock(ns), &first, from(7)), Admit::Cookie);
}

#[test]
fn a_peer_that_opens_handshakes_as_fast_as_it_may_does_not_starve_the_others() {
    let mut f = std::vec![0u8; 43 + 136];
    f[..4].copy_from_slice(b"WGD1");
    f[4..36].fill(2);
    f[36..41].copy_from_slice(&[10, 0, 2, 0, 24]);
    f[41..43].copy_from_slice(&1420u16.to_be_bytes());
    let public = Responder::new([2; 32]).public();
    let (a, b) = (
        Peer::new([1; 32], public, [0; 32]),
        Peer::new([5; 32], public, [0; 32]),
    );
    let (mut bad, mut good) = if a.public() < b.public() {
        (a, b)
    } else {
        (b, a)
    };
    f[43..75].copy_from_slice(&bad.public());
    f[75..79].copy_from_slice(&[192, 0, 2, 1]);
    f[111..143].copy_from_slice(&good.public());
    f[143..147].copy_from_slice(&[192, 0, 2, 2]);
    let mut t = Tunnel::new(&f, [3; 32], OWN, MAC, 64512).unwrap();
    let mut rng = ChaCha20Rng::from_seed([9; 32]);
    let (mut n, mut ok, mut tries, mut mine, mut out) = (0u32, 0, 0, 0, [0u8; 128]);
    let mut go = |p: &mut Peer, t: &mut Tunnel, at: Endpoint, ns: u64| {
        let mut mk = |p: &mut Peer| {
            n += 1;
            let mut ts = [0u8; 12];
            ts[..4].copy_from_slice(&n.to_be_bytes());
            p.initiate(n, ts, 0, &mut rng).unwrap()
        };
        let first = mk(p);
        let mut r2 = ChaCha20Rng::from_seed([4; 32]);
        let c = t
            .jar
            .reply(&first, &Tunnel::source(at), ns / 1_000_000_000, &mut r2)
            .unwrap();
        p.accept_cookie(c, 0).unwrap();
        let m = mk(p);
        t.handshake(clock(ns), &m, at, &mut out) == Some(92)
    };
    let (mut ns, mut next, mut i) = (0u64, 2_000 * MS + 13 * MS, 0u32);
    while ns < 30_000 * MS {
        if go(&mut bad, &mut t, from(600 + i % 4), ns) {
            mine += 1;
        }
        i += 1;
        ns += 12 * MS;
        if ns >= next {
            tries += 1;
            if go(&mut good, &mut t, from(7), ns) {
                ok += 1;
            }
            next += 1_103 * MS;
        }
    }
    // One completion in 500 ms for the greedy peer: at most 2 a second.
    assert!(mine <= 2 * 30 + 1, "{mine} handshakes of the greedy peer");
    assert!(ok * 10 >= tries * 9, "{ok} of {tries}");
}

#[test]
fn a_quiet_frame_gets_a_cookie_when_the_pool_of_heavy_passes_is_empty() {
    let (mut t, mut honest, mut rng) = tunnel();
    t.adm.set_open_for_test(0);
    let m = honest.initiate(1, [1; 12], 0, &mut rng).unwrap();
    assert_eq!(t.admit(clock(0), &m, from(7)), Admit::Cookie);
}
