// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! #1022. Check the actual parser, queue policy or guest operation at each edge.
use abi::{Error, MESSAGE_MAX};
use kcore::args::{Desc, handle_limit_arg};
use proto_data::{DIR_ENTRY_HEAD, DIR_REPLY_HEAD, DirBatch};

pub const GUEST: [(&str, usize); 7] = [
    ("descriptors", posix_fd::OPEN_MAX),
    ("pipe", proto_pipe::CAPACITY),
    ("stream", proto_pipe::sock::RING),
    ("datagram", proto_net::DATAGRAM_MAX),
    // The layer takes a pathname of PATHNAME_MAX bytes (`posix_abi::path`); the services take MAX_PATH,
    // which the host row of the same name checks.
    ("path", posix_path::PATHNAME_MAX),
    ("listen", netd::queue::BACKLOG_MAX),
    ("local", proto_pipe::sock::BACKLOG_MAX),
];

type Check = fn(usize, bool) -> bool;
const HOST: [(&str, usize, Check); 6] = [
    (
        "handles",
        kcore::handles::MAX_HANDLES as usize,
        |n, fits| {
            handle_limit_arg(n as u64)
                == if fits {
                    Ok(n as u32)
                } else {
                    Err(Error::InvalidArgs)
                }
        },
    ),
    ("message", MESSAGE_MAX, |n, fits| {
        description(n as u64, n, 0, fits)
    }),
    ("message handles", abi::MESSAGE_HANDLES, |n, fits| {
        description((n as u64) << abi::HANDLES_SHIFT, 0, n, fits)
    }),
    ("accept", netd::queue::BACKLOG_MAX, |n, fits| {
        netd::queue::wanted(n as u32) == if fits { n } else { n - 1 }
    }),
    (
        "directory page",
        (MESSAGE_MAX - DIR_REPLY_HEAD) / (DIR_ENTRY_HEAD + 5),
        |n, fits| {
            let mut page = DirBatch::new();
            for i in 0..n {
                let name = format!("{i:05}");
                if !page.push(i as u64 + 1, proto_data::KIND_FILE, name.as_bytes()) {
                    return !fits && i + 1 == n;
                }
            }
            fits
        },
    ),
    ("path", posix_path::MAX_PATH, |n, fits| {
        let mut path = vec![b'a'; n];
        path[0] = b'/';
        let mut out = [0; posix_path::MAX_PATH + 1];
        let result = posix_path::PathState::new().resolve(&path, &mut out);
        if fits {
            result == Ok(n) && out[..n] == path && out[n] == 0
        } else {
            result == Err(posix_path::PathError::TooLong)
        }
    }),
];

fn description(raw: u64, len: usize, handles: usize, fits: bool) -> bool {
    let expected = if fits {
        Ok(Desc {
            len,
            handles,
            no_wait: false,
        })
    } else {
        Err(Error::InvalidArgs)
    };
    Desc::from_send(raw) == expected && Desc::from_reply(raw) == expected
}

fn verify((name, limit, check): (&str, usize, Check)) -> Result<(), String> {
    for n in [limit - 1, limit, limit + 1] {
        if !check(n, n <= limit) {
            return Err(format!("{name}: failed at {n}, published limit {limit}"));
        }
    }
    Ok(())
}

pub fn host() -> Result<(), String> {
    for row in HOST {
        verify(row)?;
        println!("boundary: {} {} ok", row.0, row.1);
    }
    Ok(())
}

#[test]
fn published_limits_match_both_edges() {
    host().unwrap();
    for (name, n, test) in HOST {
        assert!(
            verify((name, n - 1, test)).is_err(),
            "{name} accepted a smaller limit"
        );
        assert!(
            verify((name, n + 1, test)).is_err(),
            "{name} accepted a larger limit"
        );
    }
}
