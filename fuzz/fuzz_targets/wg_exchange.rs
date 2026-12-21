// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Fixed identities and generated application inputs exercise the full protocol.
#![no_main]

use blake2::{
    Blake2s256, Blake2sMac, Digest,
    digest::{Mac, consts::U16},
};
use libfuzzer_sys::fuzz_target;
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use wg::{Cookies, Peer, Responder};

fn change(bytes: &mut [u8], data: &[u8]) {
    if let Some((&start, rest)) = data.split_first() {
        let at = start as usize % bytes.len();
        for (byte, input) in bytes[at..].iter_mut().zip(rest) {
            *byte ^= input;
        }
    }
}

// Encode the WireGuard recipient label for the fixed test identities.
fn frame(packet: &mut [u8], recipient: [u8; 32]) {
    let key = Blake2s256::new()
        .chain_update(b"mac1----")
        .chain_update(recipient)
        .finalize();
    let mut mac = <Blake2sMac<U16> as Mac>::new_from_slice(&key).unwrap();
    let n = packet.len() - 32;
    Mac::update(&mut mac, &packet[..n]);
    packet[n..n + 16].copy_from_slice(&mac.finalize().into_bytes());
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, payload)) = data.split_first() else {
        return;
    };
    let mut rng = ChaCha20Rng::from_seed([42; 32]);
    let listener = Responder::new([2; 32]);
    let mut a = Peer::new([1; 32], listener.public(), [3; 32]);
    let mut b = Peer::new([2; 32], a.public(), [3; 32]);
    let index = u32::from(mode);
    let mut request = a.initiate(index, [1; 12], 0, &mut rng).unwrap();
    let case = mode % 6;
    if case == 2 {
        change(&mut request[8..], payload);
        frame(&mut request, listener.public());
        if let Ok(hint) = listener.identify(request) {
            let _ = b.complete(hint, 256 + index, 6_000_000_000, &mut rng);
        }
        return;
    }
    if case == 1 || case == 3 {
        let mut jar = Cookies::default();
        let source = [192, 0, 2, 1, 1, mode];
        let cookie = jar
            .check(&listener.public(), &request, &source, true, 0, &mut rng)
            .unwrap()
            .unwrap();
        if case == 3 {
            let mut changed = cookie;
            change(&mut changed, payload);
            let result = a.accept_cookie(changed, 0);
            if changed != cookie {
                assert!(result.is_err());
            }
            return;
        }
        a.accept_cookie(cookie, 0).unwrap();
        request = a.initiate(index, [2; 12], 6, &mut rng).unwrap();
        assert!(
            jar.check(&listener.public(), &request, &source, true, 6, &mut rng)
                .unwrap()
                .is_none()
        );
    }
    let hint = listener.identify(request).unwrap();
    assert_eq!(hint.claimed_key(), &a.public());
    let (reply, mut server) = b
        .complete(hint, 256 + index, 6_000_000_000, &mut rng)
        .unwrap();
    if case == 4 {
        let mut changed = reply;
        change(&mut changed, payload);
        if mode & 8 != 0 {
            frame(&mut changed, a.public());
        }
        let _ = a.finish(changed, 6);
        return;
    }
    let mut client = a.finish(reply, 6).unwrap();
    let payload = &payload[..payload.len().min(1420)];
    let mut out = [0; 1452];
    let n = client.seal(6, payload, &mut out).unwrap();
    if case == 5 {
        let mut changed = out;
        change(&mut changed[..n], payload);
        if changed != out {
            assert!(server.open(6, &mut changed[..n]).is_err());
        }
    }
    let plain = server.open(6, &mut out[..n]).unwrap();
    assert_eq!(&plain[..payload.len()], payload);
    assert!(plain[payload.len()..].iter().all(|&v| v == 0));
});
