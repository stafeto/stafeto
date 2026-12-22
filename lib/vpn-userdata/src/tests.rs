// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

extern crate std;

use super::*;
use std::format;
use std::string::{String, ToString};
use std::vec::Vec;

/// The example of the guide, word for word.
const EXAMPLE: &str = "peer xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg= 10.8.0.2";
const K1: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
const K2: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
const K3: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";

fn fails(text: &str) -> Error {
    parse(text.as_bytes()).expect_err(text)
}

fn says(text: &str) -> String {
    fails(text).to_string()
}

#[test]
fn the_example_of_the_guide_passes_word_for_word() {
    let data = parse(EXAMPLE.as_bytes()).unwrap();
    assert_eq!(data.peers().len(), 1);
    assert_eq!(data.peers()[0].address, [10, 8, 0, 2]);
    assert_eq!(
        &key_text(&data.peers()[0].key)[..],
        &EXAMPLE.as_bytes()[5..49]
    );
    assert!(!data.identity_boot && data.vpc.is_none());
}

#[test]
fn the_full_form_passes_with_comments_in_any_bytes() {
    let mut text: Vec<u8> = Vec::new();
    // A comment in Cyrillic, as UTF-8 bytes.
    text.extend(b"# \xd1\x82\xd0\xb5\xd0\xbb\xd0\xb5\xd1\x84\xd0\xbe\xd0\xbd\n");
    text.extend(format!("peer {K2} 10.8.0.2\n").as_bytes());
    text.extend(b"# \xff\xfe\x00 any bytes\n");
    text.extend(format!("peer {K1} 10.8.0.3\n").as_bytes());
    text.extend(b"identity boot\n");
    let data = parse(&text).unwrap();
    assert!(data.identity_boot);
    // Sorted by key, whatever the order of the lines.
    assert_eq!(data.peers()[0].address, [10, 8, 0, 3]);
    assert_eq!(data.peers()[1].address, [10, 8, 0, 2]);
}

#[test]
fn blank_lines_crlf_tabs_and_a_missing_last_newline_pass() {
    let text = format!("\r\n  \t\r\n# note\r\n\t# note\r\npeer\t{K1}   10.8.0.2\r\nidentity  boot");
    let data = parse(text.as_bytes()).unwrap();
    assert_eq!(data.peers().len(), 1);
    assert!(data.identity_boot);
}

#[test]
fn the_order_of_the_lines_is_free() {
    let a = format!("identity boot\npeer {K1} 10.8.0.2\npeer {K3} 10.8.0.4\npeer {K2} 10.8.0.3\n");
    let b = format!("peer {K3} 10.8.0.4\npeer {K2} 10.8.0.3\npeer {K1} 10.8.0.2\nidentity boot\n");
    let (a, b) = (parse(a.as_bytes()).unwrap(), parse(b.as_bytes()).unwrap());
    assert_eq!(a, b);
    let keys: Vec<Key> = a.peers().iter().map(|p| p.key).collect();
    assert!(keys.windows(2).all(|w| w[0] < w[1]));
}

#[test]
fn the_optional_vpc_line_passes() {
    let text = format!("vpc 172.31.0.0/16\npeer {K1} 10.8.0.2\n");
    assert_eq!(
        parse(text.as_bytes()).unwrap().vpc,
        Some(Vpc {
            base: [172, 31, 0, 0],
            prefix: 16
        })
    );
}

#[test]
fn eight_peers_pass_and_the_ninth_is_named_with_its_line() {
    let mut text = String::new();
    for n in 1..=8u8 {
        text.push_str(&format!(
            "peer {} 10.8.0.{}\n",
            std::str::from_utf8(&key_text(&[n; 32])).unwrap(),
            n + 1
        ));
    }
    assert_eq!(parse(text.as_bytes()).unwrap().peers().len(), 8);
    text.push_str(&format!(
        "peer {} 10.8.0.50\n",
        std::str::from_utf8(&key_text(&[9; 32])).unwrap()
    ));
    let e = fails(&text);
    assert_eq!((e.line, e.problem), (9, Problem::TooManyPeers));
    assert_eq!(e.to_string(), "user data line 9: more than 8 peers");
}

#[test]
fn the_key_error_is_worded_as_in_the_guide() {
    let e = fails("# one\n# two\npeer short 10.8.0.2\n");
    assert_eq!((e.line, e.problem), (3, Problem::KeyLength));
    assert_eq!(
        e.to_string(),
        "user data line 3: the key must be 44 characters of base64"
    );
}

#[test]
fn no_data_and_no_peer_is_an_error_of_the_whole_data() {
    for text in ["", "\n\n", "# only a note\n", "identity boot\n"] {
        let e = fails(text);
        assert_eq!((e.line, e.problem), (0, Problem::NoPeers), "{text:?}");
    }
    assert!(says("").contains("add one line \"peer <public key> 10.8.0.2\""));
}

#[test]
fn a_script_is_refused_at_the_start_only() {
    for text in ["#!/bin/sh\n", "#cloud-config\npeer x y\n"] {
        assert_eq!(
            fails(text),
            Error {
                line: 1,
                problem: Problem::Script
            }
        );
    }
    assert!(says("#!/bin/sh").contains("does not run scripts"));
    let later = format!("# note\n#!/bin/sh\npeer {K1} 10.8.0.2\n");
    assert!(parse(later.as_bytes()).is_ok());
}

#[test]
fn private_and_preshared_keys_have_their_own_messages() {
    for text in [
        "PrivateKey = AAAA",
        "privatekey=AAAA",
        "  PrivateKey",
        "\tPRIVATEKEY =x",
    ] {
        assert_eq!(fails(text).problem, Problem::PrivateKey, "{text:?}");
    }
    for text in ["PresharedKey = AAAA", "presharedkey=x", "PresharedKey"] {
        assert_eq!(fails(text).problem, Problem::PresharedKey, "{text:?}");
    }
    let a = says("PrivateKey = AAAA");
    let b = says("PresharedKey = AAAA");
    assert!(a.contains("make a new key pair") && !a.contains("preshared"));
    assert!(b.contains("no preshared keys") && !b.contains("private"));
    assert!(!a.contains("AAAA") && !b.contains("AAAA"));
}

#[test]
fn every_key_error_is_named() {
    let line = |k: &str| format!("peer {k} 10.8.0.2\n");
    let hex = "0".repeat(63) + "1";
    assert_eq!(fails(&line(&hex)).problem, Problem::KeyHex);
    assert_eq!(fails(&line(&K1[..43])).problem, Problem::KeyLength);
    assert_eq!(fails(&line(&format!("{K1}A"))).problem, Problem::KeyLength);
    // 44 characters, one outside the alphabet.
    assert_eq!(
        fails(&line(&K1.replace('Q', "!"))).problem,
        Problem::KeyAlphabet
    );
    // No final '='.
    assert_eq!(
        fails(&line(&format!("{}A", &K1[..43]))).problem,
        Problem::KeyAlphabet
    );
    // Spare bits of the last character set: a second spelling of a key.
    assert_eq!(
        fails(&line(&format!("{}B=", &K1[..42]))).problem,
        Problem::KeyTrailingBits
    );
    let zero = std::str::from_utf8(&key_text(&[0; 32]))
        .unwrap()
        .to_string();
    assert_eq!(fails(&line(&zero)).problem, Problem::KeyZero);
}

#[test]
fn every_address_error_is_named() {
    let line = |a: &str| format!("peer {K1} {a}\n");
    for bad in [
        "10.8.0",
        "10.8.0.256",
        "10.8.0.2/32",
        "ten",
        "10.8.0.02",
        "10.8.0.2.1",
        "::1",
    ] {
        assert_eq!(fails(&line(bad)).problem, Problem::AddressSyntax, "{bad}");
    }
    for bad in [
        "0.0.0.0",
        "127.0.0.1",
        "224.0.0.1",
        "255.255.255.255",
        "169.254.169.254",
    ] {
        assert_eq!(fails(&line(bad)).problem, Problem::AddressUnusable, "{bad}");
    }
}

#[test]
fn every_shape_error_is_named() {
    let cases: &[(&str, Problem)] = &[
        ("peer\n", Problem::PeerFields),
        ("peer KEY\n", Problem::PeerFields),
        ("peer KEY 10.8.0.2 extra\n", Problem::PeerFields),
        ("Peer x y\n", Problem::UnknownWord),
        ("[Interface]\n", Problem::UnknownWord),
        ("AllowedIPs = 0.0.0.0/0\n", Problem::UnknownWord),
        ("identity\n", Problem::IdentityValue),
        ("identity tpm\n", Problem::IdentityValue),
        ("identity boot now\n", Problem::IdentityValue),
        ("vpc\n", Problem::VpcSyntax),
        ("vpc 10.0.0.0\n", Problem::VpcSyntax),
        ("vpc 10.0.0.0/0\n", Problem::VpcSyntax),
        ("vpc 10.0.0.0/33\n", Problem::VpcSyntax),
        ("vpc 10.0.0.0/08\n", Problem::VpcSyntax),
        ("vpc 10.0.0.0/+8\n", Problem::VpcSyntax),
        ("vpc 10.0.0/8\n", Problem::VpcSyntax),
        ("vpc 10.0.0.1/8\n", Problem::VpcBits),
        ("peer\u{e9} x y\n", Problem::NotText),
        ("peer\0 x y\n", Problem::NotText),
    ];
    for (text, problem) in cases {
        assert_eq!(
            fails(text),
            Error {
                line: 1,
                problem: *problem
            },
            "{text:?}"
        );
    }
    let long = format!("peer {} 10.8.0.2\n", "A".repeat(MAX_LINE));
    assert_eq!(fails(&long).problem, Problem::LineTooLong);
}

#[test]
fn repeats_name_the_earlier_line() {
    let a = format!("peer {K1} 10.8.0.2\n# n\npeer {K1} 10.8.0.3\n");
    assert_eq!(
        fails(&a),
        Error {
            line: 3,
            problem: Problem::DuplicateKey { first: 1 }
        }
    );
    let b = format!("peer {K1} 10.8.0.2\npeer {K2} 10.8.0.2\n");
    assert_eq!(
        fails(&b),
        Error {
            line: 2,
            problem: Problem::DuplicateAddress { first: 1 }
        }
    );
    let c = "identity boot\nidentity boot\n";
    assert_eq!(
        fails(c),
        Error {
            line: 2,
            problem: Problem::IdentityRepeated { first: 1 }
        }
    );
    let d = "vpc 10.0.0.0/8\n\nvpc 10.0.0.0/8\n";
    assert_eq!(
        fails(d),
        Error {
            line: 3,
            problem: Problem::VpcRepeated { first: 1 }
        }
    );
    // The earlier line is the line of the peer, after the insertion that sorted the peers.
    let e =
        format!("peer {K3} 10.8.0.4\npeer {K1} 10.8.0.2\npeer {K2} 10.8.0.3\npeer {K1} 10.8.0.9\n");
    assert_eq!(
        fails(&e),
        Error {
            line: 4,
            problem: Problem::DuplicateKey { first: 2 }
        }
    );
}

#[test]
fn one_error_refuses_the_whole_data_and_the_first_one_is_reported() {
    let text = format!("peer {K1} 10.8.0.2\npeer bad 10.8.0.3\nunknown\n");
    assert_eq!(fails(&text).line, 2);
}

#[test]
fn no_message_holds_a_byte_of_the_data() {
    let secret = "SECRETSECRETSECRETSECRETSECRETSECRETSECR";
    let texts = [
        format!("peer {secret} 10.8.0.2"),
        format!("peer {K1} 10.9.9.9.{secret}"),
        format!("PrivateKey = {secret}"),
        format!("{secret} x y"),
        format!("peer {K1} 127.0.0.77"),
        format!("peer {K1} 10.9.9.9\npeer {K1} 10.9.9.9"),
    ];
    for text in texts {
        let e = fails(&text);
        let said = e.to_string();
        for word in ["SECRET", "127.0.0.77", "10.9.9.9", "AQEB"] {
            assert!(!said.contains(word), "{said}");
        }
        // The debug form of an error and of a peer holds no key either.
        assert!(!format!("{e:?}").contains("AQEB"));
    }
    let data = parse(format!("peer {K1} 10.8.0.2").as_bytes()).unwrap();
    assert!(
        !format!("{data:?}").contains("AQEB") && !format!("{:?}", data.peers()).contains("AQEB")
    );
}

#[test]
fn the_limit_of_16_kib() {
    let mut text = format!("peer {K1} 10.8.0.2\n").into_bytes();
    text.resize(MAX_SIZE, b'#');
    assert!(parse(&text).is_ok());
    text.push(b'#');
    assert_eq!(
        fails(std::str::from_utf8(&text).unwrap()),
        Error {
            line: 0,
            problem: Problem::TooLarge
        }
    );
    assert!(says(std::str::from_utf8(&text).unwrap()).starts_with("user data: larger than 16 KiB"));
}

#[test]
fn a_key_has_one_spelling() {
    for fill in [1u8, 2, 77, 255] {
        let key = [fill; 32];
        let text = format!(
            "peer {} 10.8.0.2",
            std::str::from_utf8(&key_text(&key)).unwrap()
        );
        assert_eq!(parse(text.as_bytes()).unwrap().peers()[0].key, key);
    }
    let mut key = [0; 32];
    for (i, b) in key.iter_mut().enumerate() {
        *b = (i * 37 + 11) as u8;
    }
    let text = format!(
        "peer {} 10.8.0.2",
        std::str::from_utf8(&key_text(&key)).unwrap()
    );
    assert_eq!(parse(text.as_bytes()).unwrap().peers()[0].key, key);
}

/// The most work the reader does on 16 KiB: lines of one byte, lines of the longest peer line
/// that fails late, comments, a ninth peer. Each stays within a time that a loop over the bytes
/// with a pass over the 8 peers for each line cannot exceed by orders of magnitude.
#[test]
fn sixteen_kib_of_any_shape_is_read_within_a_bound() {
    use std::time::{Duration, Instant};
    let mut shapes: Vec<Vec<u8>> = std::vec![
        b"\n".repeat(MAX_SIZE),
        b"#\n".repeat(MAX_SIZE / 2),
        b" ".repeat(MAX_SIZE),
        b"#".repeat(MAX_SIZE),
        b"\r\n".repeat(MAX_SIZE / 2),
        b"x\n".repeat(MAX_SIZE / 2),
    ];
    let mut peers = String::new();
    for n in 1..=8u8 {
        peers.push_str(&format!(
            "peer {} 10.8.0.{}\n",
            std::str::from_utf8(&key_text(&[n; 32])).unwrap(),
            n + 1
        ));
    }
    let mut full = peers.clone().into_bytes();
    full.resize(MAX_SIZE, b'\n');
    shapes.push(full);
    let mut spread = Vec::new();
    while spread.len() + 100 < MAX_SIZE {
        spread.extend(b"#\n\n  \t\n");
    }
    spread.extend(peers.as_bytes());
    spread.truncate(MAX_SIZE);
    shapes.push(spread);
    let start = Instant::now();
    for shape in &shapes {
        for _ in 0..100 {
            let _ = parse(shape);
        }
    }
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?} for {} shapes of 16 KiB, 100 times each",
        start.elapsed(),
        shapes.len()
    );
}

#[test]
fn the_canonical_text_reads_back_and_fits_its_bound() {
    let mut text = String::from("vpc 172.31.0.0/16\nidentity boot\n");
    for n in 1..=8u8 {
        text.push_str(&format!(
            "peer {} 10.255.255.{}\n",
            std::str::from_utf8(&key_text(&[n; 32])).unwrap(),
            n + 100
        ));
    }
    let data = parse(text.as_bytes()).unwrap();
    let mut out = [0u8; CANONICAL_MAX];
    let n = data.write_canonical(&mut out).unwrap();
    assert_eq!(parse(&out[..n]).unwrap(), data);
    assert!(n <= CANONICAL_MAX);
    assert!(data.write_canonical(&mut out[..n - 1]).is_none());
}

#[test]
fn a_parsed_set_writes_back_and_reads_the_same() {
    let text =
        format!("peer {K3} 10.8.0.4\nidentity boot\nvpc 172.31.0.0/16\npeer {K1} 10.8.0.2\n");
    let data = parse(text.as_bytes()).unwrap();
    let mut again = String::new();
    for p in data.peers() {
        again.push_str(&format!(
            "peer {} {}\n",
            std::str::from_utf8(&key_text(&p.key)).unwrap(),
            Ipv4Addr::from(p.address)
        ));
    }
    again.push_str("identity boot\nvpc 172.31.0.0/16\n");
    assert_eq!(parse(again.as_bytes()).unwrap(), data);
}
