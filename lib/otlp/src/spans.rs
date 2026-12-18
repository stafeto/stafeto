// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Reconstruct the paired program points of one merged capture.

use crate::records::{Ev, Item};
use crate::{Kind, Span, Status, Value};
use alloc::vec::Vec;
use trace::*;

pub struct Limits {
    pub records: usize,
    pub spans: usize,
    pub open: usize,
}

#[derive(Debug, PartialEq)]
pub enum Error {
    Limit,
    Clock,
    Label,
}

struct Slice<'a> {
    source: &'a Ev,
    point: u8,
    start: usize,
    end: Option<usize>,
}

fn boundary(e: &Ev) -> Option<(u8, bool)> {
    let point = match e.id {
        P_C_SEND | P_C_RET => P_C_SEND,
        P_C_EPOLL | P_C_EPOLL_RET => P_C_EPOLL,
        P_N_REQ_BEGIN | P_N_REQ_END => P_N_REQ_BEGIN,
        P_N_STK_BEGIN | P_N_STK_END => P_N_STK_BEGIN,
        _ => return None,
    };
    Some((point, point == e.id))
}

fn ready(records: &[Item<'_>], thread: u16, cause: u8) -> bool {
    records.iter().any(|r| {
        matches!(r, Item::Kernel(k) if k.point == abi::STAMP_READY
        && k.key as u16 == thread && (k.key >> 16) as u8 == cause)
    })
}

// A worker label is a process label. Cross-source joins require an explicit
// thread binding for each endpoint as well as the corresponding wake causes.
fn parent(
    slices: &[Slice<'_>],
    i: usize,
    records: &[Item<'_>],
    binding: &impl Fn(&str) -> Option<u16>,
) -> Option<usize> {
    let child = &slices[i];
    let end = child.end?;
    let mut candidates = slices[..i].iter().enumerate().filter(|(_, s)| {
        let Some(stop) = s.end else { return false };
        if stop <= end {
            return false;
        }
        match (s.point, child.point) {
            (P_C_EPOLL, P_C_SEND) => s.source.label == child.source.label,
            (P_C_SEND, P_N_REQ_BEGIN) if s.source.key as u16 == child.source.key as u16 => {
                let (Some(client), Some(server)) =
                    (binding(&s.source.label), binding(&child.source.label))
                else {
                    return false;
                };
                ready(
                    &records[s.start + 1..child.start],
                    server,
                    abi::WAKE_REQUEST,
                ) && ready(&records[end + 1..stop], client, abi::WAKE_REPLY)
            }
            _ => false,
        }
    });
    let (first, _) = candidates.next()?;
    candidates.next().is_none().then_some(first)
}

/// `unix_ns` is the time of the first record. `capture` identifies this
/// capture across batches. Supply bindings only for known single writers.
pub fn build(
    records: &[Item<'_>],
    hz: u64,
    unix_ns: u64,
    capture: u64,
    limits: Limits,
    binding: impl Fn(&str) -> Option<u16>,
) -> Result<Vec<Span<'static>>, Error> {
    if hz == 0 {
        return Err(Error::Clock);
    }
    if records.len() > limits.records {
        return Err(Error::Limit);
    }
    let mut slices: Vec<Slice<'_>> = Vec::new();
    let mut open: Vec<usize> = Vec::new();
    let mut last = 0;
    for (index, item) in records.iter().enumerate() {
        if item.time() < last {
            return Err(Error::Clock);
        }
        last = item.time();
        let Item::User(e) = item else { continue };
        let Some((point, begin)) = boundary(e) else {
            continue;
        };
        if e.label.len() > 64 {
            return Err(Error::Label);
        }
        if let Some(at) = open.iter().position(|&j| {
            let s = &slices[j];
            s.point == point
                && s.source.label == e.label
                && (point == P_C_EPOLL || s.source.key == e.key)
        }) {
            let j = open.swap_remove(at);
            if !begin {
                slices[j].end = Some(index);
                continue;
            }
        }
        if slices.len() >= limits.spans {
            return Err(Error::Limit);
        }
        if begin {
            if open.len() >= limits.open {
                return Err(Error::Limit);
            }
            open.push(slices.len());
        }
        slices.push(Slice {
            source: e,
            point,
            start: index,
            end: None,
        });
    }
    let time = |index: usize| {
        let ticks = records[index].time() - records[0].time();
        u64::try_from(u128::from(unix_ns) + u128::from(ticks) * 1_000_000_000 / u128::from(hz))
            .map_err(|_| Error::Clock)
    };
    let mut result: Vec<Span<'static>> = Vec::with_capacity(slices.len());
    for (i, s) in slices.iter().enumerate() {
        let (name, kind) = match s.point {
            P_C_SEND => ("socket.call", Kind::Client),
            P_C_EPOLL => ("epoll.wait", Kind::Internal),
            P_N_REQ_BEGIN => ("netd.request", Kind::Server),
            _ => ("netd.stack", Kind::Internal),
        };
        let id = s.start as u64 + 1;
        let ancestor = parent(&slices, i, records, &binding).map(|j| &result[j]);
        let root = (u128::from(capture) << 64 | u128::from(id)).to_be_bytes();
        result.push(Span {
            trace_id: ancestor.map_or(root, |p| p.trace_id),
            span_id: id.to_be_bytes(),
            parent: ancestor.map(|p| p.span_id),
            name,
            kind,
            start_unix_ns: time(s.start)?,
            end_unix_ns: time(s.end.unwrap_or(s.start))?,
            attributes: if s.end.is_none() {
                &[("unmatched", Value::Int(1))]
            } else {
                &[]
            },
            status: Status::Unset,
        });
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::Kev;

    #[test]
    fn only_bound_wakes_connect_a_request_to_its_call() {
        let user = |t, id, key, label: &str| Ev {
            t,
            id,
            key,
            label: label.into(),
        };
        let wake = |t, id, cause: u8| Kev {
            t,
            cpu: 0,
            point: abi::STAMP_READY,
            key: id | (u32::from(cause) << 16),
        };
        let send = user(1, P_C_SEND, 0x10007, "w");
        let request = wake(2, 8, abi::WAKE_REQUEST);
        let begin = user(3, P_N_REQ_BEGIN, 7, "n");
        let end = user(4, P_N_REQ_END, 7, "n");
        let reply = wake(5, 9, abi::WAKE_REPLY);
        let ret = user(6, P_C_RET, 0x10007, "w");
        let orphan = user(7, P_C_EPOLL_RET, 3, "w");
        let records = [
            Item::User(&send),
            Item::Kernel(&request),
            Item::User(&begin),
            Item::User(&end),
            Item::Kernel(&reply),
            Item::User(&ret),
            Item::User(&orphan),
        ];
        let limits = || Limits {
            records: 7,
            spans: 3,
            open: 2,
        };
        let spans = build(&records, 1_000_000, 100, 4, limits(), |s| {
            Some(if s == "w" { 9 } else { 8 })
        })
        .unwrap();
        assert_eq!(spans[1].parent, Some(1u64.to_be_bytes()));
        assert_eq!(spans[1].span_id, 3u64.to_be_bytes());
        assert_eq!(spans[1].trace_id, spans[0].trace_id);
        assert_eq!(spans[1].start_unix_ns, 2100);
        assert_eq!(spans[2].start_unix_ns, spans[2].end_unix_ns);
        assert!(matches!(
            spans[2].attributes,
            [("unmatched", Value::Int(1))]
        ));
        let unbound = build(&records, 1, 0, 4, limits(), |_| None).unwrap();
        assert_eq!(unbound[1].parent, None);
        assert_ne!(unbound[1].trace_id, unbound[0].trace_id);
        assert_eq!(unbound[1].span_id, spans[1].span_id);
        assert!(matches!(
            build(
                &records,
                1,
                0,
                4,
                Limits {
                    open: 1,
                    ..limits()
                },
                |_| None
            ),
            Err(Error::Limit)
        ));
    }
}
