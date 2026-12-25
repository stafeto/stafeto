// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Why an OTLP endpoint took a request in part (#1274): the `partial_success` of the answer as a
//! line for the console, said once for each distinct message. The message is the endpoint's own
//! text, so it is bounded and every run that may be an id or a credential is struck out.

/// The bytes of the message a line keeps.
const MESSAGE: usize = 256;
/// The distinct messages said; a later one stays unsaid.
const SAID: usize = 8;

/// The messages said so far.
#[derive(Clone, Copy)]
pub struct Said {
    hashes: [u64; SAID],
    count: usize,
}

impl Said {
    pub const NEW: Said = Said {
        hashes: [0; SAID],
        count: 0,
    };

    /// Whether `message` is new and there is room to keep it.
    fn take(&mut self, message: &[u8]) -> bool {
        // FNV-1a.
        let hash = message.iter().fold(0xcbf2_9ce4_8422_2325_u64, |h, &b| {
            (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
        });
        if self.count == SAID || self.hashes[..self.count].contains(&hash) {
            return false;
        }
        self.hashes[self.count] = hash;
        self.count += 1;
        true
    }
}

fn varint(data: &mut &[u8]) -> Option<u64> {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let (&byte, rest) = data.split_first()?;
        *data = rest;
        value |= u64::from(byte & 127) << shift;
        if byte < 128 {
            return Some(value);
        }
    }
    None
}

/// The next field: its number, and a number or the bytes.
fn field<'a>(data: &mut &'a [u8]) -> Option<(u64, u64, &'a [u8])> {
    let tag = varint(data)?;
    match tag & 7 {
        0 => Some((tag >> 3, varint(data)?, &[])),
        2 => {
            let length = usize::try_from(varint(data)?).ok()?;
            let (bytes, rest) = data.split_at_checked(length)?;
            *data = rest;
            Some((tag >> 3, 0, bytes))
        }
        _ => None,
    }
}

/// `partial_success` (field 1) of an `Export...ServiceResponse`: the number rejected (field 1)
/// and the `error_message` (field 2).
fn partial_success(mut body: &[u8]) -> Option<(u64, &[u8])> {
    while !body.is_empty() {
        let (number, _, mut partial) = field(&mut body)?;
        if number != 1 {
            continue;
        }
        let (mut rejected, mut message) = (0, &[][..]);
        while !partial.is_empty() {
            match field(&mut partial)? {
                (1, n, _) => rejected = n,
                (2, _, text) => message = text,
                _ => {}
            }
        }
        return Some((rejected, message));
    }
    None
}

struct Line<'a> {
    out: &'a mut [u8],
    length: usize,
}

impl Line<'_> {
    fn put(&mut self, bytes: &[u8]) {
        let n = bytes.len().min(self.out.len() - self.length);
        self.out[self.length..self.length + n].copy_from_slice(&bytes[..n]);
        self.length += n;
    }

    fn number(&mut self, mut n: u64) {
        let mut digits = [0; 20];
        let mut at = digits.len();
        loop {
            at -= 1;
            digits[at] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        self.put(&digits[at..]);
    }
}

/// A byte of a run that may be an id or a credential: the alphabets of account and instance
/// numbers, request ids, keys and tokens.
fn of_id(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-')
}

/// A run of 10 or more with a digit, or of 32 or more, is an id or a credential for this.
fn secret(run: &[u8]) -> bool {
    run.len() >= 32 || (run.len() >= 10 && run.iter().any(u8::is_ascii_digit))
}

/// `message` as printable ASCII with every such run as `*`, at most `MESSAGE` bytes. The runs
/// are judged on the whole message, so a cut shows no part of one.
fn redact(mut message: &[u8], out: &mut Line<'_>) {
    let end = out.length + MESSAGE;
    while !message.is_empty() && out.length < end {
        let run = message.iter().take_while(|&&b| of_id(b)).count();
        if run == 0 {
            let b = message[0];
            out.put(&[if (b' '..=b'~').contains(&b) { b } else { b' ' }]);
            message = &message[1..];
            continue;
        }
        let (word, rest) = message.split_at(run);
        if secret(word) {
            out.put(b"*");
        } else {
            out.put(&word[..word.len().min(end - out.length)]);
        }
        message = rest;
    }
}

/// The console line for the answer `body` of a request taken in part, into `out`: its length,
/// or 0 when this message was said before.
pub fn reason(said: &mut Said, body: &[u8], out: &mut [u8]) -> usize {
    let mut line = Line { out, length: 0 };
    let Some((rejected, message)) = partial_success(body) else {
        line.put(b"cwrelay: partial success: no reason readable in the answer");
        return if said.take(&[]) { line.length } else { 0 };
    };
    line.put(b"cwrelay: partial success: ");
    line.number(rejected);
    line.put(b" rejected: ");
    let from = line.length;
    redact(message, &mut line);
    let length = line.length;
    if said.take(&line.out[from..length]) {
        length
    } else {
        0
    }
}
