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

fn require_rejection(accepted: bool) {
    assert!(!accepted, "flipped MAC accepted");
}
fn require_fresh(first: &[u8], second: &[u8]) {
    assert_ne!(&first[8..16], &second[8..16], "repeated transport counter");
}

#[test]
fn corrupt_packets_cannot_advance_state() {
    let (mut a, mut b, mut rng) = pair();
    let init = a.initiate(1, [2; 12], 0, &mut rng).unwrap();
    for i in 116..132 {
        let mut bad = init;
        bad[i] ^= 1;
        require_rejection(b.respond(bad, 2, 0, &mut rng).is_ok());
    }
    let (reply, mut server) = b.respond(init, 2, 0, &mut rng).unwrap();
    let mut client = a.finish(reply, 0).unwrap();
    let mut first = [0; 32];
    let mut second = [0; 32];
    client.seal(0, &[], &mut first).unwrap();
    client.seal(0, &[], &mut second).unwrap();
    require_fresh(&first, &second);
    let mut invalid = second;
    invalid[10] ^= 1;
    assert_eq!(server.open(1, &mut invalid), Err(Error::Auth));
    server.open(1, &mut second).unwrap();
    server.open(1, &mut first).unwrap();
}

// Negative controls operate on observations only. No bypass exists in the peer.
#[test]
#[should_panic(expected = "flipped MAC accepted")]
fn control_bad_verdict() {
    require_rejection(true);
}
#[test]
#[should_panic(expected = "repeated transport counter")]
fn control_duplicate_record() {
    require_fresh(&[0; 32], &[0; 32]);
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
    let n = server.seal(105, &[], &mut out).unwrap();
    client.open(105, &mut out[..n]).unwrap();
    assert_eq!(client.action(105), Action::Initiate);
    assert_eq!(server.action(120), Action::Wait);
    assert_eq!(server.action(180), Action::Expire);
    assert_eq!(client.seal(180, &[], &mut out), Err(Error::Expired));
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
