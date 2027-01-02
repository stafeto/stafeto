// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use super::*;
use proto_wire::Writer;

const GOLDEN: &str = include_str!("../golden.txt");

fn golden(name: &str) -> Vec<u8> {
    let hex = GOLDEN
        .lines()
        .filter_map(|l| l.split_once(' '))
        .find(|(n, _)| *n == name)
        .unwrap_or_else(|| panic!("no line {name} in golden.txt"))
        .1;
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

const SUBMIT: Submit = Submit {
    bcl_start: 0x0100_0000,
    bcl_end: 0x0100_0100,
    rcl_start: 0x0100_1000,
    rcl_end: 0x0100_1200,
    qma: 0x0101_0000,
    qms: 0x0008_0000,
    qts: 0x0109_0000,
    flags: FLUSH_CACHE,
    wait_session: 2,
    wait_seq: 0x0102_0304_0506_0708,
};

fn requests() -> [(&'static str, Request); 8] {
    [
        ("open", Request::Open { overflow: 4 << 20 }),
        (
            "param",
            Request::Param {
                param: param::CROSS_SESSION_WAIT,
            },
        ),
        (
            "pool_add",
            Request::PoolAdd {
                purpose: Purpose::Overflow,
                length: 4 << 20,
            },
        ),
        ("pool_drop", Request::PoolDrop { pool: 3 }),
        ("submit", Request::Submit(SUBMIT)),
        (
            "wait_number",
            Request::Wait {
                target: Target::Number(9),
                timeout_ns: u64::MAX,
            },
        ),
        (
            "wait_room",
            Request::Wait {
                target: Target::Room,
                timeout_ns: 1_000_000,
            },
        ),
        ("state", Request::State),
    ]
}

fn replies() -> [(&'static str, Method, Reply); 7] {
    [
        (
            "open_reply",
            Method::Open,
            Reply::Open {
                session: 7,
                address_limit: 1 << 30,
            },
        ),
        (
            "param_reply",
            Method::Param,
            Reply::Param { value: 0x0744_3356 },
        ),
        (
            "pool_add_reply",
            Method::PoolAdd,
            Reply::PoolAdd {
                pool: 3,
                address: 0x0100_0000,
            },
        ),
        ("pool_drop_reply", Method::PoolDrop, Reply::PoolDrop),
        (
            "submit_reply",
            Method::Submit,
            Reply::Submit {
                seq: 9,
                completed: 7,
                overflow_peak: 0x2_0000,
                lost: 1,
            },
        ),
        ("wait_reply", Method::Wait, Reply::Wait { completed: 9 }),
        (
            "state_reply",
            Method::State,
            Reply::State {
                resets: 1,
                completed: 9,
                overflow_peak: 0x2_0000,
                lost: 1,
            },
        ),
    ]
}

#[test]
fn requests_have_the_golden_bytes_and_read_back() {
    for (name, request) in requests() {
        let mut w = Writer::new();
        request.write(&mut w).unwrap();
        assert_eq!(w.as_bytes(), golden(name), "{name}");
        assert_eq!(Request::read(w.as_bytes()), Ok(request), "{name}");
    }
}

#[test]
fn replies_have_the_golden_bytes_and_read_back() {
    for (name, method, reply) in replies() {
        let mut w = Writer::new();
        reply.write(&mut w).unwrap();
        assert_eq!(w.as_bytes(), golden(name), "{name}");
        assert_eq!(Reply::read(method, w.as_bytes()), Ok(reply), "{name}");
    }
}

#[test]
fn every_method_has_a_request() {
    for method in Method::ALL {
        assert!(
            requests().iter().any(|(_, r)| r.method() == method),
            "{method:?}"
        );
        assert_eq!(Method::from_number(method.number()), Some(method));
    }
}

#[test]
fn a_request_of_another_size_is_refused() {
    for (name, _) in requests() {
        let bytes = golden(name);
        let mut long = bytes.clone();
        long.push(0);
        assert_eq!(Request::read(&long), Err(Status::BadSize), "{name}");
        assert_eq!(
            Request::read(&bytes[..bytes.len() - 1]),
            Err(Status::BadSize),
            "{name}"
        );
    }
}

#[test]
fn another_version_and_method_are_refused() {
    let mut bytes = golden("state");
    bytes[2] = 2;
    assert_eq!(Request::read(&bytes), Err(Status::BadVersion));
    let mut bytes = golden("state");
    bytes[0] = 8;
    assert_eq!(Request::read(&bytes), Err(Status::UnknownMethod));
}

fn refused(request: Request) {
    let mut w = Writer::new();
    request.write(&mut w).unwrap();
    assert_eq!(
        Request::read(w.as_bytes()),
        Err(code(INVALID)),
        "{request:?}"
    );
}

#[test]
fn values_out_of_range_are_refused() {
    for length in [0, 1, PAGE + 1, POOL_MAX + PAGE] {
        refused(Request::PoolAdd {
            purpose: Purpose::Buffers,
            length,
        });
    }
    refused(Request::Open { overflow: 100 });
    for bad in [
        Submit {
            bcl_end: 0,
            ..SUBMIT
        },
        Submit {
            rcl_end: SUBMIT.rcl_start,
            ..SUBMIT
        },
        Submit {
            qma: u32::MAX,
            qms: 2,
            ..SUBMIT
        },
        Submit { flags: 2, ..SUBMIT },
        Submit {
            wait_session: 0,
            ..SUBMIT
        },
    ] {
        refused(Request::Submit(bad));
    }
}

#[test]
fn a_reply_with_a_bad_field_is_refused() {
    let read = |method, reply: Reply| {
        let mut w = Writer::new();
        reply.write(&mut w).unwrap();
        Reply::read(method, w.as_bytes())
    };
    for address in [0, 100, ADDRESS_END] {
        assert!(read(Method::PoolAdd, Reply::PoolAdd { pool: 1, address }).is_err());
    }
    assert!(
        read(
            Method::Open,
            Reply::Open {
                session: 0,
                address_limit: 1 << 30
            }
        )
        .is_err()
    );
    assert!(
        read(
            Method::Submit,
            Reply::Submit {
                seq: 3,
                completed: 4,
                overflow_peak: 0,
                lost: 0
            }
        )
        .is_err()
    );
}

#[test]
fn a_refusal_is_the_status_alone() {
    let bytes = proto_wire::reply(code(FULL));
    assert_eq!(Reply::read(Method::Submit, &bytes), Err(code(FULL)));
}

#[test]
fn the_tile_state_stands_on_a_page() {
    refused(Request::Submit(Submit {
        qts: 0x0109_0010,
        ..SUBMIT
    }));
}

#[test]
fn a_state_reply_loses_no_more_than_it_resets() {
    let mut bytes = golden("state_reply");
    bytes[24] = 2;
    assert_eq!(Reply::read(Method::State, &bytes), Err(code(INVALID)));
}
