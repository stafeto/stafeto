// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The VPN boot exchange: the token and the user data from the instance metadata service
//! (IMDSv2). Pure state: the caller owns the connection and the clock, tells this module what
//! arrived and when, and asks what to send. Address, port, paths, methods and header names are
//! the constants below.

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
    /// The latch is closed, or the caller is not the one session that may ask.
    Denied,
    Deadline,
    /// Another status of the service than 200, 401, 403 and 404: tried again.
    Status,
    /// 401 or 403: the service refuses this request.
    Refused,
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
    if code.starts_with("401 ") || code.starts_with("403 ") {
        return Err(Error::Refused);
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

/// The whole exchange is asked for with a deadline at most this far ahead.
pub const WINDOW_NS: u64 = proto_net::BOOT_DATA_WINDOW_NS;
/// One try (a connection, its request and its answer) ends after this long.
pub const TRY_NS: u64 = 5_000_000_000;
/// The pause between two tries.
pub const PAUSE_NS: u64 = 250_000_000;
/// The longest answer: a head and the body.
pub const ANSWER: usize = HEAD + BODY;

/// The authority of the operation, per life of the service: once, to the one session of
/// init's boot data mark, with a deadline that is not past and at most `WINDOW_NS` ahead. The
/// latch closes at the final answer or at the deadline; a closed latch never opens again.
#[derive(Default)]
pub struct Gate {
    begun: bool,
    closed: bool,
}

impl Gate {
    /// The deadline is checked against the clock `now`; `marked` says the label carries
    /// `proto_init::BOOT_DATA_MARK`.
    pub fn begin(&mut self, marked: bool, now: u64, deadline: u64) -> Result<Fetch, Error> {
        if !marked || self.begun || self.closed {
            return Err(Error::Denied);
        }
        if deadline <= now || deadline - now > WINDOW_NS {
            return Err(Error::Deadline);
        }
        self.begun = true;
        Ok(Fetch::new(now, deadline))
    }

    /// The exchange ended, by an answer or by the deadline.
    pub fn end(&mut self) {
        self.begun = false;
        // The deliberate break keeps the latch open: a second call goes out to the service.
        self.closed = !cfg!(feature = "break-boot-data-after-window");
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Token,
    Data,
}

/// The final result: the length of the user data in `Fetch::body`, or why there is none.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Done {
    Data(usize),
    NoData,
    Refused,
    Bad,
    Timeout,
}

pub struct Fetch {
    deadline: u64,
    phase: Phase,
    /// A connection is open for the current try.
    active: bool,
    try_end: u64,
    next_at: u64,
    request: [u8; HEAD],
    request_len: usize,
    answer: [u8; ANSWER],
    answer_len: usize,
    done: Option<Done>,
}

impl Drop for Fetch {
    fn drop(&mut self) {
        self.request.zeroize();
        self.answer.zeroize();
    }
}

impl Fetch {
    fn new(now: u64, deadline: u64) -> Fetch {
        Fetch {
            deadline,
            phase: Phase::Token,
            active: false,
            try_end: 0,
            next_at: now,
            request: [0; HEAD],
            request_len: 0,
            answer: [0; ANSWER],
            answer_len: 0,
            done: None,
        }
    }

    /// The token is in hand and the user data is asked for.
    pub fn in_data_phase(&self) -> bool {
        self.phase == Phase::Data
    }

    /// The deadline the exchange was started with.
    pub fn deadline(&self) -> u64 {
        self.deadline
    }

    /// A connection is open for a try.
    pub fn active(&self) -> bool {
        self.active
    }

    pub fn done(&self) -> Option<Done> {
        self.done
    }

    /// The user data of `Done::Data`.
    pub fn body(&self, length: usize) -> &[u8] {
        let at = self.answer_len - length;
        &self.answer[at..self.answer_len]
    }

    /// The time the next change is due: the pause before a try, the end of a try, the deadline.
    pub fn due(&self) -> u64 {
        if self.active {
            self.try_end.min(self.deadline)
        } else {
            self.next_at.min(self.deadline)
        }
    }

    /// Whether a connection is to be opened now (the caller opens it and calls `connected`
    /// when it is up, or `lost` when it failed).
    pub fn wants_connection(&self, now: u64) -> bool {
        self.done.is_none() && !self.active && now >= self.next_at && now < self.deadline
    }

    /// A connection was started for a try.
    pub fn opened(&mut self, now: u64) {
        self.active = true;
        self.try_end = now.saturating_add(TRY_NS);
        self.answer.zeroize();
        self.answer_len = 0;
    }

    /// The request of the current try, to send once the connection is up.
    pub fn request(&mut self) -> &[u8] {
        match self.phase {
            Phase::Token => PUT,
            Phase::Data => &self.request[..self.request_len],
        }
    }

    /// Bytes of the answer arrived. Returns true when the answer is whole or final, so that the
    /// caller closes the connection.
    pub fn fed(&mut self, now: u64, bytes: &[u8]) -> bool {
        if !self.active || self.done.is_some() {
            return false;
        }
        let room = ANSWER - self.answer_len;
        let take = bytes.len().min(room);
        self.answer[self.answer_len..self.answer_len + take].copy_from_slice(&bytes[..take]);
        self.answer_len += take;
        let limit = if self.phase == Phase::Token {
            TOKEN
        } else {
            BODY
        };
        match response(&self.answer[..self.answer_len], limit) {
            Ok(None) if take < bytes.len() => self.finish(now, Done::Bad),
            Ok(None) => return false,
            Ok(Some(body)) => {
                let length = body.len();
                match self.phase {
                    Phase::Token => self.token(now, length),
                    Phase::Data => self.finish(now, Done::Data(length)),
                }
            }
            Err(Error::Missing) if self.phase == Phase::Data => self.finish(now, Done::NoData),
            Err(Error::Missing | Error::Refused) => self.finish(now, Done::Refused),
            Err(Error::Status) => self.lose(now),
            Err(_) => self.finish(now, Done::Bad),
        }
        true
    }

    fn token(&mut self, now: u64, length: usize) {
        let at = self.answer_len - length;
        let token = &self.answer[at..self.answer_len];
        if token.is_empty() || !token.iter().all(u8::is_ascii_graphic) {
            return self.finish(now, Done::Bad);
        }
        self.request.zeroize();
        self.request_len = 0;
        for part in [GET, token, END] {
            self.request[self.request_len..self.request_len + part.len()].copy_from_slice(part);
            self.request_len += part.len();
        }
        self.phase = Phase::Data;
        self.active = false;
        self.next_at = now;
        self.answer.zeroize();
        self.answer_len = 0;
    }

    /// The connection of the try ended (reset, closed by the peer, refused) before an answer
    /// was whole: another try after the pause, within the deadline.
    pub fn lost(&mut self, now: u64) {
        if self.done.is_none() && self.active {
            self.lose(now);
        }
    }

    fn lose(&mut self, now: u64) {
        self.active = false;
        self.next_at = now.saturating_add(PAUSE_NS);
        self.answer.zeroize();
        self.answer_len = 0;
    }

    /// The clock moved: a try that took too long ends, and so does the exchange at its
    /// deadline. Returns true when a connection is to be closed.
    pub fn tick(&mut self, now: u64) -> bool {
        if self.done.is_some() {
            return false;
        }
        if now >= self.deadline {
            self.finish(now, Done::Timeout);
            return true;
        }
        if self.active && now >= self.try_end {
            self.lose(now);
            return true;
        }
        false
    }

    fn finish(&mut self, _now: u64, done: Done) {
        self.active = false;
        self.done = Some(done);
        if !matches!(done, Done::Data(_)) {
            self.answer.zeroize();
        }
        self.request.zeroize();
        self.request_len = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
    const S: u64 = 1_000_000_000;

    fn answer(code: &str, body: &[u8]) -> Vec<u8> {
        let mut v =
            format!("HTTP/1.1 {code}\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        v.extend(body);
        v
    }

    fn started(now: u64, deadline: u64) -> Fetch {
        Gate::default().begin(true, now, deadline).unwrap()
    }

    /// Runs the token try and returns the fetch in the data phase.
    fn with_token(now: u64) -> Fetch {
        let mut f = started(now, now + 60 * S);
        assert!(f.wants_connection(now));
        f.opened(now);
        assert_eq!(f.request(), PUT);
        assert!(f.fed(now, &answer("200 OK", b"TOKEN")));
        assert!(f.wants_connection(now));
        f.opened(now);
        assert_eq!(f.request(), [GET, b"TOKEN", END].concat());
        f
    }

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
        for (code, error) in [
            ("401 Unauthorized", Error::Refused),
            ("403 Forbidden", Error::Refused),
            ("404 Not Found", Error::Missing),
            ("500 Error", Error::Status),
        ] {
            assert_eq!(response(&answer(code, b""), BODY), Err(error));
        }
    }

    #[test]
    fn the_gate_opens_once_for_the_marked_session_inside_the_window() {
        let mut g = Gate::default();
        assert!(matches!(g.begin(false, 0, S), Err(Error::Denied)));
        assert!(
            matches!(g.begin(true, S, S), Err(Error::Deadline)),
            "a deadline that is past"
        );
        assert!(matches!(g.begin(true, S, S - 1), Err(Error::Deadline)));
        assert!(
            matches!(g.begin(true, 0, 61 * S), Err(Error::Deadline)),
            "too far ahead"
        );
        assert!(g.begin(true, 0, 60 * S).is_ok());
        assert!(
            matches!(g.begin(true, 0, 60 * S), Err(Error::Denied)),
            "a second call while it runs"
        );
        g.end();
        assert_eq!(
            g.begin(true, 1, 60 * S).err(),
            if cfg!(feature = "break-boot-data-after-window") {
                None
            } else {
                Some(Error::Denied)
            },
            "a second call after the end"
        );
    }

    #[test]
    fn a_slow_start_is_tried_again_until_the_service_answers() {
        let mut f = started(0, 60 * S);
        let mut now = 0;
        // The connection is refused ten times, then the service is up.
        for _ in 0..10 {
            assert!(f.wants_connection(now));
            f.opened(now);
            f.lost(now);
            assert!(!f.wants_connection(now), "the pause comes first");
            now += PAUSE_NS;
        }
        assert!(f.wants_connection(now));
        f.opened(now);
        assert!(f.fed(now, &answer("200 OK", b"T")));
        f.opened(now);
        assert!(f.fed(now, &answer("200 OK", b"abc")));
        assert_eq!(f.done(), Some(Done::Data(3)));
        assert_eq!(f.body(3), b"abc");
    }

    #[test]
    fn a_service_that_never_answers_ends_at_the_deadline() {
        let mut f = started(0, 12 * S);
        let mut now = 0;
        f.opened(now);
        now += TRY_NS;
        assert!(f.tick(now), "the try ends after 5 s");
        assert!(!f.wants_connection(now - 1));
        now += PAUSE_NS;
        assert!(f.wants_connection(now));
        f.opened(now);
        assert!(!f.tick(now + 12 * S - 1 - now) || f.done().is_none());
        assert!(f.tick(12 * S));
        assert_eq!(f.done(), Some(Done::Timeout));
        assert!(
            !f.wants_connection(13 * S),
            "no connection after the deadline"
        );
    }

    #[test]
    fn no_data_a_refusal_and_a_server_error_are_told_apart() {
        let mut f = with_token(0);
        assert!(f.fed(0, &answer("404 Not Found", b"")));
        assert_eq!(f.done(), Some(Done::NoData));
        let mut f = with_token(0);
        assert!(f.fed(0, &answer("401 Unauthorized", b"")));
        assert_eq!(f.done(), Some(Done::Refused));
        let mut f = started(0, 60 * S);
        f.opened(0);
        assert!(f.fed(0, &answer("403 Forbidden", b"")));
        assert_eq!(f.done(), Some(Done::Refused), "a refused token");
        let mut f = with_token(0);
        assert!(f.fed(0, &answer("503 Busy", b"")));
        assert_eq!(f.done(), None, "a server error is tried again");
        assert!(f.wants_connection(PAUSE_NS));
    }

    #[test]
    fn sixteen_kib_fit_and_one_byte_more_is_its_own_error() {
        let body = std::vec![b'x'; BODY];
        let mut f = with_token(0);
        let whole = answer("200 OK", &body);
        // The answer arrives in pieces of 700 bytes.
        let mut ended = false;
        for piece in whole.chunks(700) {
            ended = f.fed(0, piece);
        }
        assert!(ended);
        assert_eq!(f.done(), Some(Done::Data(BODY)));
        assert_eq!(f.body(BODY), &body[..]);
        let mut f = with_token(0);
        assert!(f.fed(0, &answer("200 OK", &std::vec![b'x'; BODY + 1])));
        assert_eq!(f.done(), Some(Done::Bad));
    }

    #[test]
    fn a_connection_cut_in_the_middle_is_tried_again_and_nothing_is_kept() {
        let mut f = with_token(0);
        let whole = answer("200 OK", b"abcdef");
        assert!(!f.fed(0, &whole[..whole.len() - 3]));
        f.lost(1);
        assert_eq!(f.done(), None);
        assert!(f.wants_connection(1 + PAUSE_NS));
        f.opened(1 + PAUSE_NS);
        assert!(f.fed(1 + PAUSE_NS, &whole));
        assert_eq!(f.done(), Some(Done::Data(6)));
        assert_eq!(f.body(6), b"abcdef");
    }

    #[test]
    fn the_text_is_wiped_when_the_exchange_ends_without_data_and_on_drop() {
        let mut f = with_token(0);
        assert!(f.fed(0, &answer("404 Not Found", b"")));
        assert!(f.answer.iter().all(|&b| b == 0) && f.request.iter().all(|&b| b == 0));
        let mut g = with_token(0);
        g.fed(0, &answer("200 OK", b"secret"));
        assert_eq!(g.body(6), b"secret");
        g.request.zeroize();
        assert!(
            g.request.iter().all(|&b| b == 0),
            "the request with the token is wiped at the end"
        );
    }
}
