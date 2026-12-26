// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The line rules the text files share: UTF-8, `\n` ends every line, no
//! trailing space, no control characters, and a limit on a line's length.

#[derive(Clone)]
pub(crate) struct Lines<'a> {
    rest: &'a str,
    number: u32,
    limit: usize,
}

impl<'a> Lines<'a> {
    pub(crate) fn new(text: &'a str, limit: usize) -> Lines<'a> {
        Lines {
            rest: text,
            number: 0,
            limit,
        }
    }

    /// The next line without its `\n`, or `Err(number)` of the line that
    /// breaks a rule. `Ok(None)` at the end.
    pub(crate) fn next_line(&mut self) -> Result<Option<(u32, &'a str)>, u32> {
        if self.rest.is_empty() {
            return Ok(None);
        }
        self.number += 1;
        let Some(end) = self.rest.find('\n') else {
            return Err(self.number);
        };
        let line = &self.rest[..end];
        self.rest = &self.rest[end + 1..];
        if line.len() > self.limit || line.ends_with(' ') || line.chars().any(|c| c.is_control()) {
            return Err(self.number);
        }
        Ok(Some((self.number, line)))
    }

    pub(crate) fn number(&self) -> u32 {
        self.number
    }

    /// The text that no call of `next_line` has taken.
    pub(crate) fn rest(&self) -> &'a str {
        self.rest
    }
}

/// The optional lines a block holds at most.
pub(crate) const OPTIONAL_MAX: usize = 16;
/// The key of an optional line is at most this long.
const KEY_MAX: usize = 32;

/// Why `Optional::skip` refused a line, by its number.
pub(crate) enum Refused {
    /// The shape of the line, a second line with its key, a key too many,
    /// a mark on a field that is written without it, or a bad value.
    Line(u32),
}

/// A field added as optional: its key and the rule of its value.
pub(crate) type Added = (&'static str, fn(&str) -> bool);

/// The fields a block of `meta` or `INDEX` knows.
pub(crate) struct Fields {
    /// The fields written without the mark, each in its place.
    pub(crate) plain: &'static [&'static str],
    /// The fields added later, each written `?key value`, with the rule of
    /// its value.
    pub(crate) optional: &'static [Added],
}

/// The fields of a test stand in for a field added later.
pub(crate) const OPTIONAL: &[Added] = &[
    #[cfg(test)]
    ("test-field", |v| v == "yes" || v == "no"),
];

fn key_ok(key: &str) -> bool {
    (1..=KEY_MAX).contains(&key.len())
        && key
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// The optional lines of one block seen so far: the keys, to refuse a
/// second line with one of them.
pub(crate) struct Optional<'a> {
    fields: Fields,
    seen: [&'a str; OPTIONAL_MAX],
    count: usize,
}

impl<'a> Optional<'a> {
    pub(crate) fn new(fields: Fields) -> Optional<'a> {
        Optional {
            fields,
            seen: [""; OPTIONAL_MAX],
            count: 0,
        }
    }

    /// Takes the optional lines that follow in `lines`. Called after each
    /// line of a block, so that no block starts with one.
    pub(crate) fn skip(&mut self, lines: &mut Lines<'a>) -> Result<(), Refused> {
        loop {
            let mut ahead = lines.clone();
            let (n, line) = match ahead.next_line() {
                Ok(Some(l)) => l,
                Ok(None) => return Ok(()),
                Err(n) => return Err(Refused::Line(n)),
            };
            let Some(marked) = line.strip_prefix('?') else {
                return Ok(());
            };
            let bad = Refused::Line(n);
            let Some((key, value)) = marked.split_once(' ') else {
                return Err(bad);
            };
            if !key_ok(key)
                || value.is_empty()
                || value.starts_with(' ')
                || self.count == OPTIONAL_MAX
                || self.seen[..self.count].contains(&key)
                || (self.fields.plain.contains(&key) && !cfg!(feature = "break-optional-mark"))
                || self
                    .fields
                    .optional
                    .iter()
                    .any(|(known, valid)| *known == key && !valid(value))
            {
                return Err(bad);
            }
            self.seen[self.count] = key;
            self.count += 1;
            *lines = ahead;
        }
    }

    /// The name of the field a line without the mark brings that the block
    /// does not know.
    pub(crate) fn unknown(&self, line: &str) -> Option<crate::Name> {
        let key = line.split_once(' ').map_or(line, |(key, _)| key);
        if self.fields.plain.contains(&key) || !key_ok(key) {
            return None;
        }
        crate::Name::new(key).ok()
    }
}

/// The value of a `key value` line when the key matches; the value is not
/// empty and starts after exactly one space.
pub(crate) fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(key)?.strip_prefix(' ')?;
    if rest.is_empty() || rest.starts_with(' ') {
        None
    } else {
        Some(rest)
    }
}

/// A decimal number without a sign, a plus or leading zeros.
pub(crate) fn decimal(text: &str) -> Option<u64> {
    if text.is_empty()
        || (text.len() > 1 && text.starts_with('0'))
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    text.parse().ok()
}

/// A name of a package or of a repository piece: `[a-z0-9][a-z0-9._+-]*`,
/// at most 64 bytes.
pub(crate) fn package_name(text: &str) -> bool {
    let b = text.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._+-".contains(&c))
}

/// Words of a list line: names separated by single spaces.
pub(crate) fn names_ok(list: &str) -> bool {
    list == "-" || list.split(' ').all(package_name)
}
