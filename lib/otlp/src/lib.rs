// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! One OTLP trace request for a service and instrumentation scope (#952).

#![no_std]

extern crate alloc;

use pbw::{Sink, bytes, fixed64, number, varint};

pub mod decode;
pub mod metrics;
pub mod records;
pub mod sender;
pub mod spans;

pub const MAX_BATCH: usize = 64 * 1024;
pub const MAX_SPANS: usize = 128;
pub const MAX_ATTRIBUTES: usize = 8;
pub const MAX_STRING: usize = 256;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    BatchFull,
    TooManySpans,
    TooManyAttributes,
    StringTooLong,
    InvalidId,
    ReversedTime,
    DuplicateService,
}

#[derive(Clone, Copy)]
pub enum Value<'a> {
    Text(&'a str),
    Int(i64),
}

pub type Attribute<'a> = (&'a str, Value<'a>);

#[derive(Clone, Copy)]
pub enum Kind {
    Internal = 1,
    Server = 2,
    Client = 3,
    Producer = 4,
    Consumer = 5,
}

#[derive(Clone, Copy)]
pub enum Status {
    Unset = 0,
    Ok = 1,
    Error = 2,
}

pub struct Span<'a> {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub parent: Option<[u8; 8]>,
    pub name: &'a str,
    pub kind: Kind,
    pub start_unix_ns: u64,
    pub end_unix_ns: u64,
    pub attributes: &'a [Attribute<'a>],
    pub status: Status,
}

struct Buffer<'a> {
    data: &'a mut [u8],
    pos: usize,
}

impl Sink for Buffer<'_> {
    fn append(&mut self, data: &[u8]) {
        if let Some(dest) = self.data.get_mut(self.pos..self.pos + data.len()) {
            dest.copy_from_slice(data);
            self.pos += data.len();
        } else {
            self.pos = self.data.len() + 1;
        }
    }
}

impl Buffer<'_> {
    fn message(
        &mut self,
        field: u64,
        write: impl FnOnce(&mut Self) -> Result<(), Error>,
    ) -> Result<(), Error> {
        varint(self, field << 3 | 2);
        // Reserve one byte. Expand the length only when needed, so an exact fit works.
        let at = self.pos;
        self.append(&[0]);
        write(self)?;
        if self.pos > self.data.len() {
            return Err(Error::BatchFull);
        }
        let size = self.pos - at - 1;
        let extra = usize::from(size >= 128) + usize::from(size >= 16384);
        if self.pos + extra > self.data.len() {
            return Err(Error::BatchFull);
        }
        if extra != 0 {
            self.data.copy_within(at + 1..self.pos, at + 1 + extra);
        }
        self.pos = at;
        varint(self, size as u64);
        self.pos += size;
        Ok(())
    }

    fn text(&mut self, field: u64, value: &str) -> Result<(), Error> {
        if value.len() > MAX_STRING {
            return Err(Error::StringTooLong);
        }
        bytes(self, field, value.as_bytes());
        Ok(())
    }

    // common/v1/common.proto: KeyValue.key=1, value=2; AnyValue.string_value=1, int_value=3.
    fn attribute(&mut self, field: u64, (key, value): Attribute<'_>) -> Result<(), Error> {
        self.message(field, |kv| {
            kv.text(1, key)?;
            kv.message(2, |v| match value {
                Value::Text(s) => v.text(1, s),
                Value::Int(i) => {
                    number(v, 3, i as u64);
                    Ok(())
                }
            })
        })
    }

    // trace/v1/trace.proto: Span.trace_id=1, span_id=2, parent_span_id=4,
    // name=5, kind=6, start_time_unix_nano=7, end_time_unix_nano=8,
    // attributes=9, status=15; Status.code=3.
    fn span(&mut self, span: &Span<'_>) -> Result<(), Error> {
        if span.trace_id == [0; 16] || span.span_id == [0; 8] || span.parent == Some([0; 8]) {
            return Err(Error::InvalidId);
        }
        if span.end_unix_ns < span.start_unix_ns {
            return Err(Error::ReversedTime);
        }
        if span.attributes.len() > MAX_ATTRIBUTES {
            return Err(Error::TooManyAttributes);
        }
        bytes(self, 1, &span.trace_id);
        bytes(self, 2, &span.span_id);
        if let Some(id) = span.parent {
            bytes(self, 4, &id);
        }
        self.text(5, span.name)?;
        number(self, 6, span.kind as u64);
        fixed64(self, 7, span.start_unix_ns);
        fixed64(self, 8, span.end_unix_ns);
        for &attr in span.attributes {
            self.attribute(9, attr)?;
        }
        self.message(15, |s| {
            number(s, 3, span.status as u64);
            Ok(())
        })
    }
}

/// Return the number of bytes written. Discard the buffer on error.
/// The caller supplies validated, redacted data and Unix time.
pub fn encode(
    out: &mut [u8],
    service: &str,
    attributes: &[Attribute<'_>],
    scope: &str,
    spans: &[Span<'_>],
) -> Result<usize, Error> {
    if spans.len() > MAX_SPANS {
        return Err(Error::TooManySpans);
    }
    if attributes.len() > MAX_ATTRIBUTES {
        return Err(Error::TooManyAttributes);
    }
    let capacity = out.len().min(MAX_BATCH);
    let mut batch = Buffer {
        data: &mut out[..capacity],
        pos: 0,
    };
    // collector/trace/v1/trace_service.proto: ExportTraceServiceRequest.resource_spans=1.
    // trace/v1/trace.proto: ResourceSpans.resource=1, scope_spans=2;
    // ScopeSpans.scope=1, spans=2. resource/v1/resource.proto: Resource.attributes=1.
    batch.message(1, |resource| {
        resource.message(1, |r| {
            r.attribute(1, ("service.name", Value::Text(service)))?;
            for &attr in attributes {
                if attr.0 == "service.name" {
                    return Err(Error::DuplicateService);
                }
                r.attribute(1, attr)?;
            }
            Ok(())
        })?;
        resource.message(2, |s| {
            // common/v1/common.proto: InstrumentationScope.name=1.
            s.message(1, |i| i.text(1, scope))?;
            for span in spans {
                s.message(2, |b| b.span(span))?;
            }
            Ok(())
        })
    })?;
    Ok(batch.pos)
}

#[cfg(test)]
mod tests;
