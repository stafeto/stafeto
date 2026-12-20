// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! OTLP/HTTP queue. The caller owns transport, deadlines and a nondecreasing clock in
//! milliseconds (any epoch). An absolute Retry-After date is a Unix time, so `response_at` takes
//! the Unix milliseconds of the same instant; `response` is the form for a caller whose clock is
//! Unix milliseconds.

use crate::MAX_BATCH;
use alloc::{collections::VecDeque, format, vec::Vec};

const LIFETIME_MS: u64 = 30_000;
const MAX_ATTEMPTS: u8 = 3;
const MAX_HEADERS: usize = 8192;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Host,
    Full,
    TooLarge,
    NoRequest,
    InvalidResponse,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Accepted,
    Permanent(u16),
    RetryAt(u64),
    Exhausted,
}

struct Batch {
    request: Vec<u8>,
    expires: u64,
    ready: u64,
    attempts: u8,
}

pub struct Sender {
    queue: VecDeque<Batch>,
    limit: usize,
    pending: bool,
}

impl Sender {
    /// Count the in-flight request against the limit of eight.
    pub fn new(limit: usize) -> Self {
        Self {
            queue: VecDeque::new(),
            limit: limit.min(8),
            pending: false,
        }
    }

    /// Refuse the incoming batch when full so the caller can count the loss.
    pub fn enqueue(&mut self, host: &str, body: &[u8], now_ms: u64) -> Result<(), Error> {
        self.post("traces", host, body, now_ms)
    }

    pub fn metrics(&mut self, host: &str, body: &[u8], now_ms: u64) -> Result<(), Error> {
        self.post("metrics", host, body, now_ms)
    }

    fn post(&mut self, path: &str, host: &str, body: &[u8], now_ms: u64) -> Result<(), Error> {
        if self.queue.len() >= self.limit {
            return Err(Error::Full);
        }
        if body.len() > MAX_BATCH {
            return Err(Error::TooLarge);
        }
        if host.is_empty()
            || host.len() > 255
            || !host
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b".-:[]".contains(&c))
        {
            return Err(Error::Host);
        }
        let mut request = format!("POST /v1/{path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-protobuf\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        request.extend_from_slice(body);
        self.queue.push_back(Batch {
            request,
            expires: now_ms.saturating_add(LIFETIME_MS),
            ready: now_ms,
            attempts: 0,
        });
        Ok(())
    }

    /// Complete each returned request with `response` or `failed` before polling again.
    pub fn poll(&mut self, now_ms: u64) -> Option<&[u8]> {
        if self.pending {
            return None;
        }
        while self.queue.front().is_some_and(|b| now_ms >= b.expires) {
            self.queue.pop_front();
        }
        let batch = self.queue.front_mut()?;
        if now_ms < batch.ready {
            return None;
        }
        batch.attempts += 1;
        self.pending = true;
        Some(&batch.request)
    }

    /// Supply complete HTTP headers including the empty line. On malformed
    /// input the request remains pending until the transport reports failure.
    /// The answer of the collector, for a caller whose clock `now_ms` is Unix milliseconds.
    pub fn response(
        &mut self,
        headers: &[u8],
        now_ms: u64,
        random: impl FnOnce() -> u32,
    ) -> Result<Outcome, Error> {
        self.response_at(headers, now_ms, Some(now_ms), random)
    }

    /// The answer of the collector at `now_ms` of the caller's clock, which is `unix_ms`
    /// Unix milliseconds (None when the realtime clock is not set: a Retry-After date is then
    /// ignored and the backoff alone decides).
    pub fn response_at(
        &mut self,
        headers: &[u8],
        now_ms: u64,
        unix_ms: Option<u64>,
        random: impl FnOnce() -> u32,
    ) -> Result<Outcome, Error> {
        if !self.pending {
            return Err(Error::NoRequest);
        }
        let (code, wait) = parse(headers, unix_ms)?;
        if matches!(code, 429 | 502 | 503 | 504) {
            return self.retry(now_ms, wait, random);
        }
        self.pending = false;
        self.queue.pop_front();
        Ok(if (200..300).contains(&code) {
            Outcome::Accepted
        } else {
            Outcome::Permanent(code)
        })
    }

    pub fn failed(&mut self, now_ms: u64, random: impl FnOnce() -> u32) -> Result<Outcome, Error> {
        self.retry(now_ms, 0, random)
    }

    fn retry(
        &mut self,
        now_ms: u64,
        wait: u64,
        random: impl FnOnce() -> u32,
    ) -> Result<Outcome, Error> {
        if !self.pending {
            return Err(Error::NoRequest);
        }
        self.pending = false;
        let batch = self.queue.front_mut().ok_or(Error::NoRequest)?;
        let base = 1000u64 << (batch.attempts - 1);
        let delay = base + u64::from(random()) % (base / 2);
        batch.ready = now_ms.saturating_add(delay.max(wait));
        if batch.attempts >= MAX_ATTEMPTS || batch.ready >= batch.expires {
            self.queue.pop_front();
            return Ok(Outcome::Exhausted);
        }
        Ok(Outcome::RetryAt(batch.ready))
    }
}

// IMF-fixdate, for example Sun, 06 Nov 1994 08:49:37 GMT.
fn date_ms(value: &str) -> Option<u64> {
    if !value.is_ascii()
        || value.len() != 29
        || !value.ends_with(" GMT")
        || &value[3..5] != ", "
        || &value[19..20] != ":"
        || &value[22..23] != ":"
    {
        return None;
    }
    let year = value[12..16].parse::<u64>().ok()?;
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|m| *m == &value[8..11])?;
    let day = value[5..7].parse::<u64>().ok()?;
    let hour = value[17..19].parse::<u64>().ok()?;
    let minute = value[20..22].parse::<u64>().ok()?;
    let second = value[23..25].parse::<u64>().ok()?;
    let leaps = |y: u64| y / 4 - y / 100 + y / 400;
    if year < 1970 || hour >= 24 || minute >= 60 || second >= 60 {
        return None;
    }
    let months = [
        31,
        28 + leaps(year) - leaps(year - 1),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1..=months[month]).contains(&day) {
        return None;
    }
    let days = (year - 1970) * 365 + leaps(year - 1) - leaps(1969)
        + months[..month].iter().sum::<u64>()
        + day
        - 1;
    Some((((days * 24 + hour) * 60 + minute) * 60 + second) * 1000)
}

fn parse(headers: &[u8], unix_ms: Option<u64>) -> Result<(u16, u64), Error> {
    if headers.len() > MAX_HEADERS {
        return Err(Error::TooLarge);
    }
    let text = core::str::from_utf8(headers).map_err(|_| Error::InvalidResponse)?;
    let mut lines = text
        .strip_suffix("\r\n\r\n")
        .ok_or(Error::InvalidResponse)?
        .split("\r\n");
    let mut status = lines
        .next()
        .ok_or(Error::InvalidResponse)?
        .split_ascii_whitespace();
    if !matches!(status.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
        return Err(Error::InvalidResponse);
    }
    let code = status
        .next()
        .filter(|v| v.len() == 3)
        .and_then(|s| s.parse().ok())
        .filter(|c| (100..=599).contains(c))
        .ok_or(Error::InvalidResponse)?;
    let mut wait = 0;
    for line in lines {
        let (key, value) = line.split_once(':').ok_or(Error::InvalidResponse)?;
        if key.eq_ignore_ascii_case("Retry-After") {
            let value = value.trim();
            let delay = value
                .parse::<u64>()
                .ok()
                .map(|s| s.saturating_mul(1000))
                .or_else(|| date_ms(value).map(|t| unix_ms.map_or(0, |now| t.saturating_sub(now))))
                .unwrap_or(u64::MAX);
            wait = wait.max(delay);
        }
    }
    Ok((code, wait))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn post_bytes_and_queue_capacity() {
        let mut s = Sender::new(1);
        s.enqueue("collector:4318", &[0, 255], 0).unwrap();
        assert_eq!(s.poll(0).unwrap(), b"POST /v1/traces HTTP/1.1\r\nHost: collector:4318\r\nContent-Type: application/x-protobuf\r\nContent-Length: 2\r\n\r\n\0\xff");
        assert_eq!(s.enqueue("x", b"x", 1), Err(Error::Full));
        assert!(s.poll(2).is_none());
        assert_eq!(
            s.response(b"HTTP/1.1 200 OK\r\n\r\n", 3, || 0),
            Ok(Outcome::Accepted)
        );
        assert!(s.poll(4).is_none());
        assert_eq!(s.enqueue("x\r\nbad", b"", 4), Err(Error::Host));
    }

    #[test]
    fn retry_preserves_bytes_and_permanent_failure_advances() {
        let mut s = Sender::new(2);
        s.enqueue("x", b"first", 0).unwrap();
        s.enqueue("x", b"second", 0).unwrap();
        let bytes = s.poll(0).unwrap().to_vec();
        assert_eq!(
            s.response(b"HTTP/1.1 503 Busy\r\nretry-after: 4\r\n\r\n", 10, || 12),
            Ok(Outcome::RetryAt(4010))
        );
        assert!(s.poll(4009).is_none());
        assert_eq!(s.poll(4010).unwrap(), bytes);
        assert_eq!(
            s.response(b"HTTP/1.1 400 Bad Request\r\n\r\n", 4011, || 0),
            Ok(Outcome::Permanent(400))
        );
        assert!(s.poll(4012).unwrap().ends_with(b"second"));
    }

    #[test]
    fn retry_after_date_and_expiry() {
        let mut s = Sender::new(1);
        s.enqueue("x", b"x", 0).unwrap();
        s.poll(0).unwrap();
        assert_eq!(
            s.response(
                b"HTTP/1.1 429 Busy\r\nRetry-After: Thu, 01 Jan 1970 00:00:04 GMT\r\n\r\n",
                500,
                || 0
            ),
            Ok(Outcome::RetryAt(4000))
        );
        s.poll(4000).unwrap();
        assert_eq!(
            s.response(
                b"HTTP/1.1 504 Timeout\r\nRetry-After: 26\r\n\r\n",
                4000,
                || 0
            ),
            Ok(Outcome::Exhausted)
        );
    }

    #[test]
    fn a_date_is_read_against_the_unix_clock_whatever_the_senders() {
        // The sender's clock counts from the start of the program: 500 ms is 4 000 000 ms
        // (1970-01-01 01:06:40) in Unix time, and the collector says 01:06:44.
        let mut s = Sender::new(1);
        s.enqueue("x", b"x", 0).unwrap();
        s.poll(0).unwrap();
        assert_eq!(
            s.response_at(
                b"HTTP/1.1 429 Busy\r\nRetry-After: Thu, 01 Jan 1970 01:06:44 GMT\r\n\r\n",
                500,
                Some(4_000_000),
                || 0
            ),
            Ok(Outcome::RetryAt(4500))
        );
        // No realtime clock: the date is ignored and the backoff of a second decides.
        s.poll(4500).unwrap();
        assert_eq!(
            s.response_at(
                b"HTTP/1.1 429 Busy\r\nRetry-After: Thu, 01 Jan 1970 01:06:44 GMT\r\n\r\n",
                4500,
                None,
                || 0
            ),
            Ok(Outcome::RetryAt(6500))
        );
    }

    #[test]
    fn any_2xx_is_accepted() {
        for code in ["200 OK", "202 Accepted", "204 No Content"] {
            let mut s = Sender::new(1);
            s.enqueue("x", b"x", 0).unwrap();
            s.poll(0).unwrap();
            let head = format!("HTTP/1.1 {code}\r\n\r\n");
            assert_eq!(s.response(head.as_bytes(), 1, || 0), Ok(Outcome::Accepted));
        }
        let mut s = Sender::new(1);
        s.enqueue("x", b"x", 0).unwrap();
        s.poll(0).unwrap();
        assert_eq!(
            s.response(b"HTTP/1.1 301 Moved\r\n\r\n", 1, || 0),
            Ok(Outcome::Permanent(301))
        );
    }

    #[test]
    fn failures_back_off_and_stop_at_three_attempts() {
        let mut s = Sender::new(1);
        s.enqueue("x", b"x", 0).unwrap();
        for (now, due) in [(0, 1017), (1017, 3034)] {
            s.poll(now).unwrap();
            assert_eq!(s.failed(now, || 17), Ok(Outcome::RetryAt(due)));
        }
        s.poll(3034).unwrap();
        assert_eq!(s.failed(3034, || 17), Ok(Outcome::Exhausted));
        assert!(s.poll(9000).is_none());
    }
}
