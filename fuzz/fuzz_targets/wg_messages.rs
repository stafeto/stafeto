// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

#![no_main]
use libfuzzer_sys::fuzz_target;
use wg::{Message, parse};

fuzz_target!(|bytes: &[u8]| {
    if let Ok(message) = parse(bytes) {
        assert_eq!(&bytes[1..4], &[0; 3]);
        match message {
            Message::Initiation(_) => assert_eq!((bytes[0], bytes.len()), (1, 148)),
            Message::Response(_) => assert_eq!((bytes[0], bytes.len()), (2, 92)),
            Message::Cookie(_) => assert_eq!((bytes[0], bytes.len()), (3, 64)),
            Message::Data {
                receiver,
                counter,
                ciphertext,
            } => {
                assert_eq!(bytes[0], 4);
                assert_eq!(receiver.to_le_bytes(), bytes[4..8]);
                assert_eq!(counter.to_le_bytes(), bytes[8..16]);
                assert!(ciphertext.len() >= 16);
            }
        }
    }
});
