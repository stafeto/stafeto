// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use super::*;

fn sample() -> Span<'static> {
    Span {
        trace_id: *b"0123456789abcdef",
        span_id: *b"abcdefgh",
        parent: None,
        name: "x",
        kind: Kind::Server,
        start_unix_ns: 1,
        end_unix_ns: 2,
        attributes: &[],
        status: Status::Ok,
    }
}

#[test]
fn one_request_fits_exactly() {
    // 21 bytes of Resource, 3 of InstrumentationScope and 55 of Span.
    let expected = b"\x0a\x57\x0a\x15\x0a\x13\x0a\x0cservice.name\x12\x03\x0a\x01a\
        \x12\x3e\x0a\x03\x0a\x01s\x12\x37\x0a\x100123456789abcdef\x12\x08abcdefgh\
        \x2a\x01x\x30\x02\x39\x01\0\0\0\0\0\0\0\x41\x02\0\0\0\0\0\0\0\x7a\x02\x18\x01";
    let mut out = [0; 89];
    assert_eq!(
        encode(&mut out, "a", &[], "s", &[sample()]),
        Ok(expected.len())
    );
    assert_eq!(&out, expected);
    for n in 0..out.len() {
        assert_eq!(
            encode(&mut out[..n], "a", &[], "s", &[sample()]),
            Err(Error::BatchFull)
        );
    }
}

fn read(data: &mut &[u8]) -> u64 {
    let mut v = 0;
    for shift in (0..64).step_by(7) {
        let b = *data.split_off_first().unwrap();
        v |= u64::from(b & 127) << shift;
        if b < 128 {
            return v;
        }
    }
    panic!("invalid varint")
}

fn field(mut data: &[u8], id: u64) -> &[u8] {
    while !data.is_empty() {
        let tag = read(&mut data);
        let n = match tag & 7 {
            0 => {
                let mut rest = data;
                read(&mut rest);
                data.len() - rest.len()
            }
            1 => 8,
            2 => read(&mut data) as usize,
            _ => panic!("unexpected wire type"),
        };
        let body = data.split_off(..n).unwrap();
        if tag >> 3 == id {
            return body;
        }
    }
    panic!("missing field {id}")
}

#[test]
fn nested_values_round_trip() {
    let label = "z".repeat(MAX_STRING);
    let attrs = [("result", Value::Int(-7))];
    let span = Span {
        parent: Some(*b"parent01"),
        name: &label,
        start_unix_ns: 1_800_000_000_000_000_000,
        end_unix_ns: 1_800_000_000_000_001_000,
        attributes: &attrs,
        status: Status::Error,
        ..sample()
    };
    let mut buf = [0; 1024];
    let size = encode(
        &mut buf,
        "svc",
        &[("role", Value::Text("worker"))],
        "net",
        &[span],
    )
    .unwrap();
    let resource = field(&buf[..size], 1);
    let service = field(field(resource, 1), 1);
    assert_eq!(field(service, 1), b"service.name");
    assert_eq!(field(field(service, 2), 1), b"svc");
    let scope = field(resource, 2);
    assert_eq!(field(field(scope, 1), 1), b"net");
    let body = field(scope, 2);
    assert_eq!(field(body, 4), b"parent01");
    assert_eq!(field(body, 5), label.as_bytes());
    assert_eq!(field(body, 7), 1_800_000_000_000_000_000u64.to_le_bytes());
    let attr = field(body, 9);
    assert_eq!(field(attr, 1), b"result");
    assert_eq!(read(&mut field(field(attr, 2), 3)) as i64, -7);
    assert_eq!(field(field(body, 15), 3), &[2]);
}

#[test]
fn input_and_batch_limits() {
    let mut out = [0; MAX_BATCH + 1];
    let attrs = [("n", Value::Int(1)); MAX_ATTRIBUTES + 1];
    let too_long = "x".repeat(MAX_STRING + 1);
    for (span, error) in [
        (
            Span {
                attributes: &attrs,
                ..sample()
            },
            Error::TooManyAttributes,
        ),
        (
            Span {
                name: &too_long,
                ..sample()
            },
            Error::StringTooLong,
        ),
        (
            Span {
                trace_id: [0; 16],
                ..sample()
            },
            Error::InvalidId,
        ),
        (
            Span {
                end_unix_ns: 0,
                ..sample()
            },
            Error::ReversedTime,
        ),
    ] {
        assert_eq!(encode(&mut out, "s", &[], "a", &[span]), Err(error));
    }
    let spans: [_; MAX_SPANS + 1] = core::array::from_fn(|_| sample());
    assert_eq!(
        encode(&mut out, "s", &[], "a", &spans),
        Err(Error::TooManySpans)
    );
    let long = &too_long[..MAX_STRING];
    let big = [("first", Value::Text(long)), ("second", Value::Text(long))];
    let spans: [_; MAX_SPANS] = core::array::from_fn(|_| Span {
        attributes: &big,
        ..sample()
    });
    assert_eq!(
        encode(&mut out, "s", &[], "a", &spans),
        Err(Error::BatchFull)
    );
}

#[test]
fn the_independent_reader_reads_what_the_encoder_wrote() {
    let attrs = [("n", Value::Int(-3)), ("k", Value::Text("v"))];
    let span = Span {
        parent: Some(*b"parent01"),
        attributes: &attrs,
        ..sample()
    };
    let mut out = [0; 512];
    let n = encode(
        &mut out,
        "svc",
        &[("r", Value::Int(1))],
        "sc",
        &[span, sample()],
    )
    .unwrap();
    let got = decode::request(&out[..n]).unwrap();
    assert_eq!(got.service, "svc");
    assert_eq!(got.scope, "sc");
    assert_eq!(got.resource_attributes, [("r".into(), decode::Any::Int(1))]);
    assert_eq!(got.spans.len(), 2);
    assert_eq!(got.spans[0].parent, Some(*b"parent01"));
    assert_eq!(
        got.spans[0].attributes[0],
        ("n".into(), decode::Any::Int(-3))
    );
    assert_eq!(got.spans[1].parent, None);
    assert_eq!(got.spans[1].end_unix_ns, 2);
    // Every truncation is refused or reads fewer fields; none panics.
    for cut in 0..n {
        let _ = decode::request(&out[..cut]);
    }
    assert!(decode::request(&out[..n - 1]).is_err());
}
