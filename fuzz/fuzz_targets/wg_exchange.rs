// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Fixed identities and generated application inputs exercise the full protocol.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use wg::{Cookies, Peer, Responder};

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
    if mode & 1 != 0 {
        let mut jar = Cookies::default();
        let source = [192, 0, 2, 1, 1, mode];
        let cookie = jar
            .check(&listener.public(), &request, &source, true, 0, &mut rng)
            .unwrap()
            .unwrap();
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
    let mut client = a.finish(reply, 6).unwrap();
    let payload = &payload[..payload.len().min(1420)];
    let mut out = [0; 1452];
    let n = client.seal(6, payload, &mut out).unwrap();
    let plain = server.open(6, &mut out[..n]).unwrap();
    assert_eq!(&plain[..payload.len()], payload);
    assert!(plain[payload.len()..].iter().all(|&v| v == 0));
});
