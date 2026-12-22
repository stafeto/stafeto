// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! One VPN boot exchange. The transport owns the deadline and feeds
//! contiguous response bytes from the internal stack.

use zeroize::Zeroize;

pub const BODY: usize = 16 * 1024;
pub const HEAD: usize = 2048;
const TOKEN: usize = 1024;
const PUT:&[u8]=b"PUT /latest/api/token HTTP/1.1\r\nHost: 169.254.169.254\r\nX-aws-ec2-metadata-token-ttl-seconds: 60\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const GET: &[u8] =
    b"GET /latest/user-data HTTP/1.1\r\nHost: 169.254.169.254\r\nX-aws-ec2-metadata-token: ";
const END: &[u8] = b"\r\nConnection: close\r\n\r\n";

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Denied,
    Deadline,
    Status,
    Missing,
    Length,
    Oversize,
    Framing,
    Token,
}

pub fn response(bytes: &[u8], limit: usize) -> Result<Option<&[u8]>, Error> {
    let Some(at) = bytes[..bytes.len().min(HEAD)]
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
    else {
        return if bytes.len() >= HEAD {
            Err(Error::Framing)
        } else {
            Ok(None)
        };
    };
    let head = core::str::from_utf8(&bytes[..at]).map_err(|_| Error::Framing)?;
    let mut lines = head.split("\r\n");
    let status = lines.next().ok_or(Error::Framing)?;
    if !head.is_ascii() || !status.bytes().all(|b| (32..=126).contains(&b)) {
        return Err(Error::Framing);
    }
    let code = status
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status.strip_prefix("HTTP/1.0 "))
        .ok_or(Error::Framing)?;
    if code.starts_with("404 ") {
        return Err(Error::Missing);
    }
    if !code.starts_with("200 ") {
        return Err(Error::Status);
    }
    let mut size = None;
    for line in lines {
        let (key, value) = line.split_once(':').ok_or(Error::Framing)?;
        if key.is_empty()
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || key.eq_ignore_ascii_case("Transfer-Encoding")
            || !value.bytes().all(|b| b == 9 || (32..=126).contains(&b))
        {
            return Err(Error::Framing);
        }
        if key.eq_ignore_ascii_case("Content-Length") {
            let value = value.trim_ascii();
            if size.is_some() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::Length);
            }
            size = Some(value.parse::<usize>().map_err(|_| Error::Oversize)?);
        }
    }
    let n = size.ok_or(Error::Length)?;
    if n > limit.min(BODY) {
        return Err(Error::Oversize);
    }
    let body = &bytes[at + 4..];
    if body.len() > n {
        return Err(Error::Framing);
    }
    Ok((body.len() == n).then_some(body))
}

#[derive(Default)]
pub struct Once(bool);

impl Once {
    /// Only the dedicated control session can consume the latch.
    pub fn begin(&mut self, control: bool, now_ns: u64) -> Result<Exchange, Error> {
        if !control || self.0 {
            return Err(Error::Denied);
        }
        self.0 = true;
        Ok(Exchange {
            deadline: now_ns.saturating_add(5_000_000_000),
            request: [0; HEAD],
            len: 0,
            attempts: 0,
            waiting: false,
            next: now_ns,
        })
    }
}

pub struct Exchange {
    deadline: u64,
    request: [u8; HEAD],
    len: usize,
    attempts: u8,
    waiting: bool,
    next: u64,
}
impl Drop for Exchange {
    fn drop(&mut self) {
        self.request.zeroize();
    }
}

impl Exchange {
    pub fn start(&mut self, now: u64) -> Result<&'static [u8], Error> {
        self.request.zeroize();
        self.len = 0;
        self.waiting = false;
        if now >= self.deadline || self.attempts >= 3 || now < self.next {
            return Err(Error::Deadline);
        }
        self.attempts += 1;
        self.waiting = true;
        self.next = now.saturating_add(250_000_000);
        Ok(PUT)
    }

    /// Called with a complete token response. Clear the source on all paths.
    pub fn authorize(&mut self, now: u64, reply: &mut [u8]) -> Result<&[u8], Error> {
        let result = self.build(now, reply);
        reply.zeroize();
        result?;
        Ok(&self.request[..self.len])
    }

    fn build(&mut self, now: u64, reply: &[u8]) -> Result<(), Error> {
        if now >= self.deadline {
            return Err(Error::Deadline);
        }
        if !core::mem::take(&mut self.waiting) {
            return Err(Error::Denied);
        }
        let token = response(reply, TOKEN)?.ok_or(Error::Token)?;
        if token.is_empty() || !token.iter().all(u8::is_ascii_graphic) {
            return Err(Error::Token);
        }
        for part in [GET, token, END] {
            self.request[self.len..self.len + part.len()].copy_from_slice(part);
            self.len += part.len();
        }
        Ok(())
    }

    pub fn finish(self, now: u64, reply: &[u8]) -> Result<&[u8], Error> {
        if now >= self.deadline {
            return Err(Error::Deadline);
        }
        if self.len == 0 {
            return Err(Error::Denied);
        }
        response(reply, BODY)?.ok_or(Error::Length)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
    #[test]
    fn framing() {
        for n in 0..OK.len() {
            assert_eq!(response(&OK[..n], BODY), Ok(None));
        }
        assert_eq!(response(OK, BODY), Ok(Some(&b"abc"[..])));
        for (header, error) in [
            ("Content-Length: 16385", Error::Oversize),
            ("Content-Length: -1", Error::Length),
            ("Date: x", Error::Length),
            ("Content-Length: 1\r\ncontent-length: 1", Error::Length),
            (
                "Transfer-Encoding: chunked\r\nContent-Length: 1",
                Error::Framing,
            ),
        ] {
            assert_eq!(
                response(
                    format!("HTTP/1.1 200 OK\r\n{header}\r\n\r\n").as_bytes(),
                    BODY
                ),
                Err(error)
            );
        }
        let mut max = b"HTTP/1.1 200 OK\r\nContent-Length: 16384\r\n\r\n".to_vec();
        max.extend([0; BODY]);
        assert_eq!(response(&max, BODY).unwrap().unwrap().len(), BODY);
        max.push(0);
        assert_eq!(response(&max, BODY), Err(Error::Framing));
    }
    #[test]
    fn one_control_attempt_even_on_failure() {
        for success in [false, true] {
            let mut gate = Once::default();
            assert!(matches!(gate.begin(false, 0), Err(Error::Denied)));
            let mut x = gate.begin(true, 0).unwrap();
            assert_eq!(x.start(0), Ok(PUT));
            if success {
                let mut token = OK.to_vec();
                assert_eq!(
                    x.authorize(1, &mut token).unwrap(),
                    [GET, b"abc", END].concat()
                );
                assert!(token.iter().all(|b| *b == 0));
                assert_eq!(x.finish(2, OK), Ok(&b"abc"[..]));
            } else {
                let mut denied = b"HTTP/1.1 500 Error\r\nContent-Length: 0\r\n\r\n".to_vec();
                assert_eq!(x.authorize(1, &mut denied), Err(Error::Status));
                assert_eq!(x.finish(2, OK), Err(Error::Denied));
            }
            assert!(matches!(gate.begin(true, 5), Err(Error::Denied)));
        }
        let mut x = Once::default().begin(true, 0).unwrap();
        for n in 0..3 {
            assert_eq!(x.start(n * 250_000_000), Ok(PUT));
        }
        assert_eq!(x.start(750_000_000), Err(Error::Deadline));
        assert_eq!(x.finish(5_000_000_000, OK), Err(Error::Deadline));
    }
}
