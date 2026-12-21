// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The datagram a name server answers with, as the resolver of relibc reads it: `Dns::parse`
//! over arbitrary bytes, then what `lookup_host` and `lookup_addr` do with the records.
//!
//! Every input must end without a panic (a timeout of the fuzzer is a failure, so the work is
//! bounded too). When the parse succeeds, a second reader that shares no code with it (it skips
//! names and takes the records by offset) must find the same records of the answer section,
//! so a record of the authority or additional section never reaches the caller, and every A
//! record the lookup keeps has its four bytes inside the datagram, after the questions.

#![no_main]

use libfuzzer_sys::fuzz_target;
use relibc_dns::dns::Dns;
use relibc_dns::lookup::reverse_name;

/// The end of the name at `pos`: labels up to a zero byte, or a two-byte pointer.
fn skip_name(data: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *data.get(pos)?;
        match len & 0xC0 {
            0xC0 => {
                data.get(pos + 1)?;
                return Some(pos + 2);
            }
            0 if len == 0 => return Some(pos + 1),
            0 => pos += 1 + usize::from(len),
            _ => return None,
        }
    }
}

/// The records of the answer section as (type, class, offset of the data, length of the data),
/// read by the counts of the header.
fn answer_section(data: &[u8]) -> Option<(usize, Vec<(u16, u16, usize, usize)>)> {
    let be = |at: usize| Some(u16::from_be_bytes([*data.get(at)?, *data.get(at + 1)?]));
    let (questions, answers) = (be(4)?, be(6)?);
    let mut pos = 12;
    for _ in 0..questions {
        pos = skip_name(data, pos)? + 4;
        if pos > data.len() {
            return None;
        }
    }
    let start = pos;
    let mut records = Vec::new();
    for _ in 0..answers {
        pos = skip_name(data, pos)?;
        let (kind, class, length) = (be(pos)?, be(pos + 2)?, usize::from(be(pos + 8)?));
        pos += 10;
        if pos + length > data.len() {
            return None;
        }
        records.push((kind, class, pos, length));
        pos += length;
    }
    Some((start, records))
}

fuzz_target!(|data: &[u8]| {
    let Ok(dns) = Dns::parse(data) else {
        return;
    };
    // Every record takes at least the 11 bytes of its fixed part: the work follows the size.
    assert!(dns.answers.len() <= data.len() / 11);
    assert!(dns.queries.len() <= data.len() / 5);
    for name in dns
        .answers
        .iter()
        .map(|a| &a.name)
        .chain(dns.queries.iter().map(|q| &q.name))
    {
        // A byte over 0x7F is one char and two bytes of the string: at most 255 chars.
        assert!(name.chars().count() <= 255);
    }
    let (start, records) = answer_section(data).expect("the parser took what the reader cannot");
    assert_eq!(records.len(), dns.answers.len());
    for (answer, &(kind, class, at, length)) in dns.answers.iter().zip(&records) {
        assert_eq!((answer.a_type, answer.a_class), (kind, class));
        assert!(at >= start && at + length <= data.len());
        assert_eq!(answer.data, &data[at..at + length]);
        // What `lookup_addr` makes of a PTR record: a name that ends with the NUL.
        if answer.a_type == 0x000C {
            let name = reverse_name(&answer.data);
            assert_eq!(name.last(), Some(&0));
        }
    }
    // The filter of `lookup_host`: the A records of the class IN with four bytes.
    for answer in &dns.answers {
        if answer.a_type == 0x0001 && answer.a_class == 0x0001 && answer.data.len() == 4 {
            let found = records
                .iter()
                .any(|&(_, _, at, length)| length == 4 && data[at..at + 4] == answer.data[..]);
            assert!(found, "an address that is no record of the answer section");
        }
    }
});
