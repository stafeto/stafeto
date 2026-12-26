// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use super::*;
use hex_literal::hex;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

fn pair() -> (Peer, Peer, ChaCha20Rng) {
    let a = [1; 32];
    let b = [2; 32];
    (
        Peer::new(a, x25519(b, X25519_BASEPOINT_BYTES), [3; 32]),
        Peer::new(b, x25519(a, X25519_BASEPOINT_BYTES), [3; 32]),
        ChaCha20Rng::from_seed([7; 32]),
    )
}

#[test]
fn rfc7748_and_rfc7693() {
    let private = hex!("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    assert_eq!(
        Peer::new(private, [0; 32], [0; 32]).public(),
        hex!("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    );
    assert_eq!(
        hash(b"a", b"bc"),
        hex!("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982")
    );
}

#[test]
fn data_both_ways() {
    let (mut a, mut b, mut rng) = pair();
    let init = a.initiate(7, [1; 12], 0, &mut rng).unwrap();
    let (reply, mut server) = b.respond(init, 8, 0, &mut rng).unwrap();
    let mut client = a.finish(reply, 0).unwrap();
    let mut buf = [0; 64];
    assert_eq!(server.seal(0, &[], &mut buf), Err(Error::Unconfirmed));
    let n = client.seal(0, b"one", &mut buf).unwrap();
    let mut again = buf;
    assert_eq!(&server.open(0, &mut buf[..n]).unwrap()[..3], b"one");
    let encrypted = again;
    assert_eq!(server.open(0, &mut again[..n]), Err(Error::Replay));
    assert_eq!(again, encrypted);
    let n = server.seal(1, b"two", &mut buf).unwrap();
    assert_eq!(&client.open(1, &mut buf[..n]).unwrap()[..3], b"two");
}

#[test]
fn wireguard_go_kdf3() {
    // WireGuard/wireguard-go device/kdf_test.go, TestKDF, MIT.
    let [a, b, c] = kdf(b"test-key", b"test-input");
    assert_eq!(
        *a,
        hex!("6f0e5ad38daba1bea8a0d213688736f19763239305e0f58aba697f9ffc41c633")
    );
    assert_eq!(
        *b,
        hex!("df1194df20802a4fe594cde27e92991c8cae66c366e8106aaa937a55fa371e8a")
    );
    assert_eq!(
        *c,
        hex!("fac6e2745a325f5dc5d11a5b165aad08b0ada28e7b4e666b7c077934a4d76c24")
    );
    let [a, b, c] = kdf(b"wireguard", b"wireguard");
    assert_eq!(
        *a,
        hex!("491d43bbfdaa8750aaf535e334ecbfe5129967cd64635101c566d4caefda96e8")
    );
    assert_eq!(
        *b,
        hex!("1e71a379baefd8a79aa4662212fcafe19a23e2b609a3db7d6bcba8f560e3d25f")
    );
    assert_eq!(
        *c,
        hex!("31e1ae48bddfbe5de38f295e5452b1909a1b4e38e183926af3780b0c1e1f0160")
    );
    let [a, b, c] = kdf(b"", b"");
    assert_eq!(
        *a,
        hex!("8387b46bf43eccfcf349552a095d8315c4055beb90208fb1be23b894bc2ed5d0")
    );
    assert_eq!(
        *b,
        hex!("58a0e5f6faefccf4807bff1f05fa8a9217945762040bcec2f4b4a62bdfe0e86e")
    );
    assert_eq!(
        *c,
        hex!("0ce6ea98ec548f8e281e93e32db65621c45eb18dc6f0a7ad94178610a2f7338e")
    );
}

#[test]
fn cookie_is_bound_to_sender_mac_source_and_rotation() {
    let (mut a, b, mut rng) = pair();
    let p = b.public();
    let source = [192, 0, 2, 1, 0, 1];
    let mut jar = Cookies::default();
    let init = a.initiate(1, [1; 12], 0, &mut rng).unwrap();
    let reply = jar
        .check(&p, &init, &source, true, 0, &mut rng)
        .unwrap()
        .unwrap();
    let mut broken = reply;
    broken[63] ^= 1;
    assert_eq!(a.accept_cookie(broken, 0), Err(Error::Auth));
    a.accept_cookie(reply, 0).unwrap();
    assert_eq!(a.accept_cookie(reply, 0), Err(Error::Auth));
    let retry = a.initiate(2, [2; 12], 6, &mut rng).unwrap();
    assert!(
        jar.check(&p, &retry, &source, true, 119, &mut rng)
            .unwrap()
            .is_none()
    );
    assert!(
        jar.check(&p, &retry, &[192, 0, 2, 1, 0, 2], true, 119, &mut rng)
            .unwrap()
            .is_some()
    );
    assert!(
        jar.check(&p, &retry, &source, true, 120, &mut rng)
            .unwrap()
            .is_some()
    );
    a.expire(115);
    let expired = a.initiate(3, [3; 12], 121, &mut rng).unwrap();
    assert_eq!(&expired[132..], &[0; 16]);
}

#[test]
fn handshake_rejects_stale_timestamps_and_unconfirmed_keys() {
    let (mut a, mut b, mut rng) = pair();
    let init = a.initiate(10, [4; 12], 0, &mut rng).unwrap();
    let (reply, _) = b.respond(init, 11, 0, &mut rng).unwrap();
    assert!(matches!(
        b.respond(init, 12, 1, &mut rng),
        Err(Error::Replay)
    ));
    let mut bad = reply;
    bad[60] ^= 1;
    assert!(matches!(a.finish(bad, 0), Err(Error::Auth)));
    a.finish(reply, 0).unwrap();
    assert!(matches!(a.finish(reply, 0), Err(Error::Expired)));
    let init = a.initiate(13, [5; 12], 6, &mut rng).unwrap();
    b.psk = Secret::new([8; 32]);
    let (reply, _) = b.respond(init, 14, 6, &mut rng).unwrap();
    assert!(matches!(a.finish(reply, 6), Err(Error::Auth)));
    assert!(matches!(a.finish(reply, 96), Err(Error::Expired)));
}

#[test]
fn corrupt_packets_cannot_advance_state() {
    let (mut a, mut b, mut rng) = pair();
    let init = a.initiate(1, [2; 12], 0, &mut rng).unwrap();
    for i in 116..132 {
        let mut bad = init;
        bad[i] ^= 1;
        assert!(matches!(b.respond(bad, 2, 0, &mut rng), Err(Error::Auth)));
    }
    let (reply, mut server) = b.respond(init, 2, 0, &mut rng).unwrap();
    let mut client = a.finish(reply, 0).unwrap();
    let mut first = [0; 32];
    let mut second = [0; 32];
    client.seal(0, &[], &mut first).unwrap();
    client.seal(0, &[], &mut second).unwrap();
    assert_eq!(&first[8..16], &0u64.to_le_bytes());
    assert_eq!(&second[8..16], &1u64.to_le_bytes());
    let mut foreign = first;
    foreign[4] ^= 1;
    assert_eq!(server.open(1, &mut foreign), Err(Error::Auth));
    let mut invalid = second;
    invalid[10] ^= 1;
    assert_eq!(server.open(1, &mut invalid), Err(Error::Auth));
    server.open(1, &mut second).unwrap();
    server.open(1, &mut first).unwrap();
}

#[test]
fn noncontributory_ephemeral_is_refused_after_mac1() {
    let (mut a, mut b, mut rng) = pair();
    let mut msg = a.initiate(1, [1; 12], 0, &mut rng).unwrap();
    msg[8..40].fill(0);
    a.sign(&mut msg, 0);
    b.authenticate(&msg, 1).unwrap();
    assert!(matches!(b.respond(msg, 2, 0, &mut rng), Err(Error::Auth)));
    let mut state = Noise::start(&b.public(), &[0; 32]);
    assert!(matches!(state.dh(&b.private, &[0; 32]), Err(Error::Auth)));
}

#[test]
fn cookie_requires_the_matching_initiation_even_at_the_same_index() {
    let (mut a, b, mut rng) = pair();
    let mut cookies = Cookies::default();
    let mut server_rng = ChaCha20Rng::from_seed([9; 32]);
    let mut challenge = |msg: &[u8]| {
        cookies
            .check(&b.public(), msg, &[1; 6], true, 0, &mut server_rng)
            .unwrap()
            .unwrap()
    };
    let first = a.initiate(7, [1; 12], 0, &mut rng).unwrap();
    let old = challenge(&first);
    let next = a.initiate(7, [2; 12], 6, &mut rng).unwrap();
    assert_eq!(a.accept_cookie(old, 6), Err(Error::Auth));
    a.accept_cookie(challenge(&next), 6).unwrap();
}

#[test]
fn cached_public_material_is_sufficient_for_mac1() {
    let (mut a, mut b, mut rng) = pair();
    let msg = a.initiate(17, [1; 12], 0, &mut rng).unwrap();
    let public = b.public();
    assert_eq!(b.incoming_mac1, a.outgoing_mac1);
    assert_eq!(b.outgoing_mac1, a.incoming_mac1);
    // A test-only sentinel detects a fresh derivation from the private field.
    b.private = Secret::new([19; 32]);
    assert_eq!(b.public(), public);
    b.authenticate(&msg, 1).unwrap();
}

#[test]
fn authenticated_static_must_be_the_configured_peer() {
    let (mut a, mut b, mut rng) = pair();
    let mut other = Peer::new([17; 32], b.public(), [3; 32]);
    let msg = other.initiate(9, [9; 12], 0, &mut rng).unwrap();
    b.authenticate(&msg, 1).unwrap();
    assert!(matches!(b.respond(msg, 3, 0, &mut rng), Err(Error::Auth)));
    let valid = a.initiate(10, [1; 12], 1, &mut rng).unwrap();
    b.respond(valid, 4, 1, &mut rng).unwrap();
}

#[test]
fn retry_keepalive_and_age_boundaries() {
    let mut timer = Retry::new(0);
    assert_eq!(timer.poll(0, 333), Action::Initiate);
    assert_eq!(timer.poll(5332, 0), Action::Wait);
    assert_eq!(timer.poll(5333, 0), Action::Initiate);
    assert_eq!(timer.poll(90000, 0), Action::GiveUp);
    let (mut a, mut b, mut rng) = pair();
    let init = a.initiate(1, [2; 12], 0, &mut rng).unwrap();
    let (reply, mut server) = b.respond(init, 2, 0, &mut rng).unwrap();
    let mut client = a.finish(reply, 0).unwrap();
    let mut out = [0; 1452];
    let n = client.seal(0, &[7; 1420], &mut out).unwrap();
    assert_eq!(n, 1452);
    server.open(0, &mut out).unwrap();
    assert_eq!(server.action(9), Action::Wait);
    assert_eq!(server.action(10), Action::Keepalive);
    assert_eq!(client.action(15), Action::Initiate);
    for now in [105, 120, 164, 165] {
        let n = server.seal(now, &[], &mut out).unwrap();
        client.open(now, &mut out[..n]).unwrap();
        assert_eq!(
            client.action(now),
            if now == 165 {
                Action::Initiate
            } else {
                Action::Wait
            }
        );
        assert_eq!(server.action(now), Action::Wait);
    }
    assert_eq!(server.action(180), Action::Expire);
    assert_eq!(client.seal(180, &[], &mut out), Err(Error::Expired));
}

#[test]
fn static_agreement_is_cached_and_rejects_zero() {
    let (mut a, mut b, mut rng) = pair();
    let listener = Responder::new([2; 32]);
    let msg = a.initiate(7, [1; 12], 0, &mut rng).unwrap();
    b.private = Secret::new([19; 32]);
    let (reply, _) = b
        .complete(listener.identify(msg).unwrap(), 8, 0, &mut rng)
        .unwrap();
    a.finish(reply, 0).unwrap();
    let mut bad = Peer::new([2; 32], [0; 32], [0; 32]);
    assert!(matches!(
        bad.initiate(9, [2; 12], 1, &mut rng),
        Err(Error::Auth)
    ));
    bad.static_shared = Secret::new([0; 32]);
    let mut state = Noise::start(&bad.public(), &a.public());
    assert!(matches!(
        state.mix_shared(&bad.static_shared),
        Err(Error::Auth)
    ));
}

#[test]
fn lookup_is_bound_to_both_static_keys() {
    let (mut a, mut b, mut rng) = pair();
    let listener = Responder::new([2; 32]);
    let mut other = Peer::new([2; 32], x25519([5; 32], X25519_BASEPOINT_BYTES), [3; 32]);
    let mut foreign = Peer::new([6; 32], a.public(), [3; 32]);
    let msg = a.initiate(7, [1; 12], 0, &mut rng).unwrap();
    let hint = listener.identify(msg).unwrap();
    assert_eq!(hint.claimed_key(), &a.public());
    assert!(matches!(
        other.complete(hint, 9, 0, &mut rng),
        Err(Error::Auth)
    ));
    assert!(matches!(
        foreign.complete(listener.identify(msg).unwrap(), 9, 0, &mut rng),
        Err(Error::Auth)
    ));
    assert_eq!(other.accepted_ns, None);
    assert_eq!(foreign.accepted_ns, None);
    let mut unknown = Peer::new([7; 32], listener.public(), [3; 32]);
    let hint = listener
        .identify(unknown.initiate(8, [2; 12], 0, &mut rng).unwrap())
        .unwrap();
    let mut table = [&mut b, &mut other];
    table.sort_unstable_by_key(|p| p.remote);
    assert!(
        table
            .binary_search_by_key(hint.claimed_key(), |p| p.remote)
            .is_err()
    );
    drop(hint);
    let hint = listener.identify(msg).unwrap();
    let i = table
        .binary_search_by_key(hint.claimed_key(), |p| p.remote)
        .unwrap();
    let (reply, mut server) = table[i].complete(hint, 9, 0, &mut rng).unwrap();
    let mut client = a.finish(reply, 0).unwrap();
    let mut buf = [0; 32];
    client.seal(0, &[], &mut buf).unwrap();
    assert!(server.open(0, &mut buf).unwrap().is_empty());
}

#[test]
fn rejected_completion_preserves_replay_and_admission_state() {
    let (mut a, mut b, mut rng) = pair();
    let listener = Responder::new([2; 32]);
    let first = a.initiate(1, [1; 12], 0, &mut rng).unwrap();
    b.complete(
        listener.identify(first).unwrap(),
        2,
        1_000_000_000,
        &mut rng,
    )
    .unwrap();
    let next = a.initiate(3, [2; 12], 1, &mut rng).unwrap();
    let saved = b.sent;
    let mut bad = next;
    bad[88] ^= 1;
    a.sign(&mut bad, 1);
    assert!(matches!(
        b.complete(listener.identify(bad).unwrap(), 4, 1_020_000_000, &mut rng),
        Err(Error::Auth)
    ));
    for now in [999_999_999, 1_000_000_000, 1_019_999_999] {
        assert!(matches!(
            b.complete(listener.identify(next).unwrap(), 4, now, &mut rng),
            Err(Error::RateLimited)
        ));
        assert_eq!(b.latest, [1; 12]);
        assert_eq!(b.accepted_ns, Some(1_000_000_000));
        assert_eq!(b.sent, saved);
    }
    let (response, _) = b
        .complete(listener.identify(next).unwrap(), 4, 1_020_000_000, &mut rng)
        .unwrap();
    a.finish(response, 1).unwrap();
    assert!(matches!(
        b.complete(listener.identify(next).unwrap(), 5, 1_040_000_000, &mut rng),
        Err(Error::Replay)
    ));
}

#[test]
fn exact_wire_shapes() {
    for (kind, len) in [(1, 148), (2, 92), (3, 64), (4, 32)] {
        let mut buf = [0; 149];
        buf[0] = kind;
        assert!(parse(&buf[..len]).is_ok());
        for i in 0..len {
            assert!(parse(&buf[..i]).is_err());
        }
        if kind != 4 {
            assert!(parse(&buf[..len + 1]).is_err());
        }
        buf[1] = 1;
        assert!(parse(&buf[..len]).is_err());
    }
}

#[test]
fn mac1_is_checked_on_its_own_and_a_cookie_proves_the_source() {
    let (mut a, b, mut rng) = pair();
    let responder = Responder::new([2; 32]);
    assert_eq!(responder.public(), b.public());
    let msg = a.initiate(7, [1; 12], 0, &mut rng).unwrap();
    assert!(responder.mac1_valid(&msg));
    for i in [0, 4, 8, 60, 115, 116, 131] {
        let mut bad = msg;
        bad[i] ^= 1;
        assert!(!responder.mac1_valid(&bad), "byte {i}");
    }
    // MAC2 is outside MAC1.
    let mut other = msg;
    other[140] ^= 1;
    assert!(responder.mac1_valid(&other));
    let source = [198, 51, 100, 2, 156, 64];
    let mut jar = Cookies::for_listener(&responder.public());
    let mut server = ChaCha20Rng::from_seed([9; 32]);
    // Without a secret nothing is proven, and a zero MAC2 never is.
    assert!(!jar.proven(&msg, &source, 0));
    let reply = jar.reply(&msg, &source, 0, &mut server).unwrap();
    assert!(!jar.proven(&msg, &source, 0));
    a.accept_cookie(reply, 0).unwrap();
    let second = a.initiate(8, [2; 12], 0, &mut rng).unwrap();
    assert!(responder.mac1_valid(&second));
    assert!(jar.proven(&second, &source, 0));
    // Another address, a changed packet and an old secret prove nothing.
    assert!(!jar.proven(&second, &[198, 51, 100, 3, 156, 64], 0));
    let mut changed = second;
    changed[8] ^= 1;
    assert!(!jar.proven(&changed, &source, 0));
    assert!(!jar.proven(&second, &source, 120));
}

/// The buffer of a caller holds earlier data: none of it may reach the message, so a seal into a
/// used buffer gives the bytes of a seal into an empty one, for every length of a packet.
#[test]
fn a_used_buffer_leaves_nothing_in_the_message() {
    let (mut a, mut b, mut rng) = pair();
    let init = a.initiate(7, [1; 12], 0, &mut rng).unwrap();
    let (reply, mut server) = b.respond(init, 8, 0, &mut rng).unwrap();
    let mut client = a.finish(reply, 0).unwrap();
    let packet = [0x45; 1420];
    for len in 0..=1420 {
        let mut used = [0xaa; 1452];
        let n = client.seal(1, &packet[..len], &mut used).unwrap();
        let opened = server.open(1, &mut used[..n]).unwrap();
        assert_eq!(opened[..len], packet[..len], "length {len}");
        assert!(
            opened[len..].iter().all(|&b| b == 0),
            "padding at length {len}"
        );
    }
}

#[test]
fn rfc8439_aead() {
    let key: [u8; 32] = core::array::from_fn(|i| 0x80 + i as u8);
    let nonce = hex!("070000004041424344454647");
    let aad = hex!("50515253c0c1c2c3c4c5c6c7");
    let mut text = *b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let tag = ChaCha20Poly1305::new((&key).into())
        .encrypt_in_place_detached((&nonce).into(), &aad, &mut text)
        .unwrap();
    assert_eq!(tag.as_slice(), hex!("1ae10b594f09e26a7e902ecbd0600691"));
    assert_eq!(text[..16], hex!("d31a8d34648e60db7b86afbc53ef7ec2"));
}

/// One digest over the messages of every length up to 1,500 bytes, taken from the build with the
/// scalar ChaCha20. The tests of an AArch64 host build the NEON code (.cargo/config.toml), so they
/// compare the two.
#[test]
fn every_length_gives_the_bytes_of_the_scalar_code() {
    let key = [0x42; 32];
    let text: [u8; 1500] = core::array::from_fn(|i| (i * 31 + 7) as u8);
    let mut digest = [0; 32];
    for len in 0..=1500 {
        let mut body = [0; 1516];
        body[..len].copy_from_slice(&text[..len]);
        encrypt(&key, len as u64, &[], &mut body[..len + 16]).unwrap();
        digest = hash(&digest, &body[..len + 16]);
    }
    assert_eq!(
        digest,
        hex!("a0cc53409ac03c01a1863e86ca313b0ad23ece8ba2991378ec0c17ee5f77f304")
    );
}
