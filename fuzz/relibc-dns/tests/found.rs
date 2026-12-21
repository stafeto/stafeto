// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Inputs the fuzz targets found, and the cases of #1015, run over the copies of the pinned
//! relibc (`cargo test` in `fuzz/relibc-dns`).

use relibc_dns::dns::Dns;
use relibc_dns::lookup::{numeric, reverse_name};

#[test]
fn a_label_past_the_end_of_a_ptr_answer_gives_the_empty_name() {
    assert_eq!(reverse_name(&[3, b'd', b'n', b's', 6, 0, 0, b'r']), [0]);
    assert_eq!(reverse_name(&[3, b'd', b'n', b's']), [0]);
    assert_eq!(reverse_name(&[9, b'a']), [0]);
    assert_eq!(
        reverse_name(&[
            3, b'd', b'n', b's', 6, b'g', b'o', b'o', b'g', b'l', b'e', 0
        ]),
        b"dns.google\0"
    );
}

#[test]
fn a_name_of_four_labels_is_no_address() {
    assert_eq!(numeric("logs.eu-central-1.amazonaws.com"), None);
    assert_eq!(numeric("a.b.c.d"), None);
    assert_eq!(numeric("10.1.2.3"), Some(u32::from_ne_bytes([10, 1, 2, 3])));
}

#[test]
fn the_seed_answers_parse() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../seeds/dns_answer");
    let eight = std::fs::read(format!("{dir}/aws_four_label.bin")).unwrap();
    let dns = Dns::parse(&eight).unwrap();
    assert_eq!(dns.answers.iter().filter(|a| a.a_type == 1).count(), 8);
    let cut = std::fs::read(format!("{dir}/truncated_aws.bin")).unwrap();
    assert!(Dns::parse(&cut).is_err());
}
