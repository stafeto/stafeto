// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! An independent reader of the subset of `ExportTraceServiceRequest` that `encode` writes.
//! The collector probes and the host tests check what a sender put on the wire with it. It
//! shares no code with the encoder: it reads wire types and field numbers from the protobuf
//! encoding and the schema comments of `lib.rs`.

use alloc::string::String;
use alloc::vec::Vec;

#[derive(Debug, PartialEq, Eq)]
pub struct Malformed;

pub struct Metrics {
    pub service: String,
    pub process: String,
    pub points: Vec<(String, u64, u64, crate::metrics::Measure)>,
}

/// Strict reader of the collector probe's ExportMetricsServiceRequest subset.
pub fn metrics(data: &[u8]) -> Result<Metrics, Malformed> {
    use crate::metrics::Measure;
    use Value::{Bytes, Fixed, Varint};
    if data.len() > crate::MAX_BATCH {
        return Err(Malformed);
    }
    let [(1, Bytes(rm))] = fields(data)?[..] else {
        return Err(Malformed);
    };
    let [(1, Bytes(resource)), (2, Bytes(scope))] = fields(rm)?[..] else {
        return Err(Malformed);
    };
    let [(1, Bytes(service)), (1, Bytes(process))] = fields(resource)?[..] else {
        return Err(Malformed);
    };
    let (a, Any::Text(service)) = attribute(service)? else {
        return Err(Malformed);
    };
    let (b, Any::Text(process)) = attribute(process)? else {
        return Err(Malformed);
    };
    if a != "service.name" || b != "process.executable.name" {
        return Err(Malformed);
    }
    let mut points = Vec::new();
    let mut iter = fields(scope)?.into_iter();
    let Some((1, Bytes(s))) = iter.next() else {
        return Err(Malformed);
    };
    if !matches!(fields(s)?.as_slice(), [(1, Bytes(b"stafeto.counters"))]) {
        return Err(Malformed);
    }
    for field in iter {
        let (2, Bytes(m)) = field else {
            return Err(Malformed);
        };
        let [(1, Bytes(name)), (kind, Bytes(series))] = fields(m)?[..] else {
            return Err(Malformed);
        };
        let (start, now, value) = match (kind, fields(series)?.as_slice()) {
            (7, [(1, Bytes(p)), (2, Varint(2)), (3, Varint(1))]) => {
                let [(2, Fixed(start)), (3, Fixed(now)), (6, Fixed(value))] = fields(p)?[..] else {
                    return Err(Malformed);
                };
                if start == 0 {
                    return Err(Malformed);
                }
                (start, now, Measure::Sum(value))
            }
            (5, [(1, Bytes(p))]) => {
                let [(3, Fixed(now)), (6, Fixed(value))] = fields(p)?[..] else {
                    return Err(Malformed);
                };
                (0, now, Measure::Gauge(value))
            }
            _ => return Err(Malformed),
        };
        if now < start || now == 0 || points.len() >= 32 {
            return Err(Malformed);
        }
        points.push((text(name)?, start, now, value));
    }
    if points.is_empty() {
        return Err(Malformed);
    }
    Ok(Metrics {
        service,
        process,
        points,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Any {
    Text(String),
    Int(i64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Span {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub parent: Option<[u8; 8]>,
    pub name: String,
    pub kind: u64,
    pub start_unix_ns: u64,
    pub end_unix_ns: u64,
    pub attributes: Vec<(String, Any)>,
    pub status: u64,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Request {
    pub service: String,
    pub resource_attributes: Vec<(String, Any)>,
    pub scope: String,
    pub spans: Vec<Span>,
}

fn varint(data: &mut &[u8]) -> Result<u64, Malformed> {
    let mut value = 0u64;
    for shift in (0..70).step_by(7) {
        let (&byte, rest) = data.split_first().ok_or(Malformed)?;
        *data = rest;
        if shift == 63 && byte > 1 {
            return Err(Malformed);
        }
        value |= u64::from(byte & 127) << shift;
        if byte < 128 {
            return Ok(value);
        }
    }
    Err(Malformed)
}

enum Value<'a> {
    Varint(u64),
    Fixed(u64),
    Bytes(&'a [u8]),
}

/// The fields of one message in order: (number, value).
fn fields(mut data: &[u8]) -> Result<Vec<(u64, Value<'_>)>, Malformed> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let tag = varint(&mut data)?;
        let value = match tag & 7 {
            0 => Value::Varint(varint(&mut data)?),
            1 => {
                let (word, rest) = data.split_first_chunk::<8>().ok_or(Malformed)?;
                data = rest;
                Value::Fixed(u64::from_le_bytes(*word))
            }
            2 => {
                let n = usize::try_from(varint(&mut data)?).map_err(|_| Malformed)?;
                let body = data.get(..n).ok_or(Malformed)?;
                data = &data[n..];
                Value::Bytes(body)
            }
            _ => return Err(Malformed),
        };
        out.push((tag >> 3, value));
    }
    Ok(out)
}

fn text(data: &[u8]) -> Result<String, Malformed> {
    core::str::from_utf8(data)
        .map(String::from)
        .map_err(|_| Malformed)
}

fn attribute(data: &[u8]) -> Result<(String, Any), Malformed> {
    let (mut key, mut value) = (None, None);
    for (n, v) in fields(data)? {
        match (n, v) {
            (1, Value::Bytes(b)) => key = Some(text(b)?),
            (2, Value::Bytes(b)) => {
                for (n, v) in fields(b)? {
                    match (n, v) {
                        (1, Value::Bytes(s)) => value = Some(Any::Text(text(s)?)),
                        (3, Value::Varint(i)) => value = Some(Any::Int(i as i64)),
                        _ => return Err(Malformed),
                    }
                }
            }
            _ => return Err(Malformed),
        }
    }
    Ok((key.ok_or(Malformed)?, value.ok_or(Malformed)?))
}

fn array<const N: usize>(b: &[u8]) -> Result<[u8; N], Malformed> {
    b.try_into().map_err(|_| Malformed)
}

fn span(data: &[u8]) -> Result<Span, Malformed> {
    let mut s = Span {
        trace_id: [0; 16],
        span_id: [0; 8],
        parent: None,
        name: String::new(),
        kind: 0,
        start_unix_ns: 0,
        end_unix_ns: 0,
        attributes: Vec::new(),
        status: 0,
    };
    for (n, v) in fields(data)? {
        match (n, v) {
            (1, Value::Bytes(b)) => s.trace_id = array(b)?,
            (2, Value::Bytes(b)) => s.span_id = array(b)?,
            (4, Value::Bytes(b)) => s.parent = Some(array(b)?),
            (5, Value::Bytes(b)) => s.name = text(b)?,
            (6, Value::Varint(k)) => s.kind = k,
            (7, Value::Fixed(t)) => s.start_unix_ns = t,
            (8, Value::Fixed(t)) => s.end_unix_ns = t,
            (9, Value::Bytes(b)) => s.attributes.push(attribute(b)?),
            (15, Value::Bytes(b)) => {
                for (n, v) in fields(b)? {
                    if let (3, Value::Varint(c)) = (n, v) {
                        s.status = c;
                    }
                }
            }
            _ => return Err(Malformed),
        }
    }
    Ok(s)
}

/// Reads one request: one resource with `service.name`, one scope and its spans.
pub fn request(data: &[u8]) -> Result<Request, Malformed> {
    let mut out = Request::default();
    let mut resources = 0;
    for (n, v) in fields(data)? {
        let (1, Value::Bytes(rs)) = (n, v) else {
            return Err(Malformed);
        };
        resources += 1;
        for (n, v) in fields(rs)? {
            match (n, v) {
                (1, Value::Bytes(resource)) => {
                    for (n, v) in fields(resource)? {
                        let (1, Value::Bytes(kv)) = (n, v) else {
                            return Err(Malformed);
                        };
                        let (key, value) = attribute(kv)?;
                        if key == "service.name"
                            && let Any::Text(name) = value
                        {
                            out.service = name;
                        } else {
                            out.resource_attributes.push((key, value));
                        }
                    }
                }
                (2, Value::Bytes(scope_spans)) => {
                    for (n, v) in fields(scope_spans)? {
                        match (n, v) {
                            (1, Value::Bytes(scope)) => {
                                for (n, v) in fields(scope)? {
                                    if let (1, Value::Bytes(b)) = (n, v) {
                                        out.scope = text(b)?;
                                    }
                                }
                            }
                            (2, Value::Bytes(b)) => out.spans.push(span(b)?),
                            _ => return Err(Malformed),
                        }
                    }
                }
                _ => return Err(Malformed),
            }
        }
    }
    if resources != 1 {
        return Err(Malformed);
    }
    Ok(out)
}
