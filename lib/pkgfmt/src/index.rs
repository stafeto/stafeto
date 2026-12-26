// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The repository index `INDEX`, signed in `INDEX.sig` by a `Kind::Index`
//! block. A header, an empty line, then the entries with one empty line
//! between them, names ascending without repeats. The fields of an entry
//! come in exactly this order; the optional ones are left out whole:
//!
//! ```text
//! format 1
//! repository stafeto
//! series 0.2
//! arch aarch64
//! serial 1
//! expires 2026-12-05T00:00:00Z
//!
//! name doomgeneric
//! version e257a09527062bfb986b6e5e0780839b6cbd5b71-1
//! provides doom                 (optional)
//! depends freedoom              (optional)
//! needs display input           (optional)
//! license GPL-2.0-or-later
//! size 1105920                  (the length of the .stpkg file)
//! sha256 <64>                   (of the whole .stpkg file, trailer included)
//! recipe <64>
//! file doomgeneric-e257a095-1.stpkg
//! source src/doomgeneric-e257a095-1-src.tar.xz   (optional)
//! summary Doom engine (Doomgeneric)
//! ```
//!
//! The notes in brackets are not in the file. A line is at most 1 024 bytes.
//! After any line of the header or of an entry may stand optional lines
//! `?key value` (docs/packages.md, "Optional fields").

use crate::meta::list;
use crate::text::{
    Fields, Lines, OPTIONAL, Optional, Refused, decimal, field, names_ok, package_name,
};
use crate::{Error, time};

pub const LINE_MAX: usize = 1024;
const HEADER_KEYS: [&str; 6] = [
    "format",
    "repository",
    "series",
    "arch",
    "serial",
    "expires",
];
const ENTRY_KEYS: [&str; 12] = [
    "name", "version", "provides", "depends", "needs", "license", "size", "sha256", "recipe",
    "file", "source", "summary",
];

/// The optional lines of a block whose fields are `keys`.
fn block<'a>(keys: &'static [&'static str]) -> Optional<'a> {
    Optional::new(Fields {
        plain: keys,
        optional: OPTIONAL,
    })
}

fn skip<'a>(optional: &mut Optional<'a>, lines: &mut Lines<'a>) -> Result<(), Error> {
    optional
        .skip(lines)
        .map_err(|Refused::Line(n)| Error::BadIndex(n))
}

/// The refusal of line `n`, which is not the one its block needs.
fn refused(optional: &Optional<'_>, n: u32, line: &str) -> Error {
    match optional.unknown(line) {
        Some(name) => Error::UnknownField(n, name),
        None => Error::BadIndex(n),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header<'a> {
    pub repository: &'a str,
    pub series: &'a str,
    pub arch: &'a str,
    pub serial: u64,
    /// Seconds UTC.
    pub expires: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry<'a> {
    pub name: &'a str,
    /// `<version>-<release>`.
    pub version: &'a str,
    pub provides: Option<&'a str>,
    pub depends: Option<&'a str>,
    pub needs: Option<&'a str>,
    pub license: &'a str,
    pub size: u64,
    pub sha256: &'a str,
    pub recipe: &'a str,
    pub file: &'a str,
    pub source: Option<&'a str>,
    pub summary: &'a str,
}

impl Entry<'_> {
    pub fn depends(&self) -> impl Iterator<Item = &str> {
        list(self.depends.unwrap_or("-"))
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Index<'a> {
    pub header: Header<'a>,
    body: &'a str,
    count: u32,
}

fn hex64(v: &str) -> bool {
    v.len() == 64
        && v.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// A relative name (no leading `/`, no `.` or `..` or empty part) or an
/// `https://` address.
fn location(v: &str) -> bool {
    if let Some(rest) = v.strip_prefix("https://") {
        return !rest.is_empty() && !v.contains(' ');
    }
    !v.contains(' ') && v.split('/').all(|p| !p.is_empty() && p != "." && p != "..")
}

fn repository_ok(v: &str) -> bool {
    (1..=32).contains(&v.len())
        && v.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

fn version_ok(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 96
        && v.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._+~-".contains(&c))
}

/// The lines of one entry, its optional lines among them.
struct Reader<'l, 'a> {
    lines: &'l mut Lines<'a>,
    optional: Optional<'a>,
    /// The line of the field read last.
    last: u32,
}

impl<'a> Reader<'_, 'a> {
    /// The next field of the entry, if it carries `key`; the optional lines
    /// behind it are taken with it.
    fn take(&mut self, key: &str, may_be_left_out: bool) -> Result<Option<&'a str>, Error> {
        let mut peek = self.lines.clone();
        let Some((n, line)) = peek.next_line().map_err(Error::BadIndex)? else {
            return Err(Error::BadIndex(peek.number() + 1));
        };
        match field(line, key) {
            Some(v) => {
                *self.lines = peek;
                self.last = n;
                skip(&mut self.optional, self.lines)?;
                Ok(Some(v))
            }
            // Another key may follow; an empty line or a mismatch of a
            // required key is the caller's error.
            None if may_be_left_out && !line.is_empty() => Ok(None),
            None => Err(refused(&self.optional, n, line)),
        }
    }

    fn need(&mut self, key: &str) -> Result<&'a str, Error> {
        self.take(key, false)?.ok_or(Error::BadIndex(self.last))
    }

    fn maybe(&mut self, key: &str) -> Result<Option<&'a str>, Error> {
        self.take(key, true)
    }
}

/// Reads one entry; the cursor stops after its last line. After the entry
/// comes an empty line or the end.
fn read_entry<'a>(lines: &mut Lines<'a>) -> Result<Entry<'a>, Error> {
    let bad = Error::BadIndex;
    let mut r = Reader {
        lines,
        optional: block(&ENTRY_KEYS),
        last: 0,
    };

    let name = r.need("name")?;
    if !package_name(name) {
        return Err(bad(r.last));
    }
    let version = r.need("version")?;
    if !version_ok(version) {
        return Err(bad(r.last));
    }
    let provides = r.maybe("provides")?;
    if provides.is_some_and(|v| !names_ok(v) || v == "-") {
        return Err(bad(r.last));
    }
    let depends = r.maybe("depends")?;
    if depends.is_some_and(|v| !names_ok(v) || v == "-") {
        return Err(bad(r.last));
    }
    let needs = r.maybe("needs")?;
    if needs.is_some_and(|v| {
        !v.split(' ')
            .all(|w| matches!(w, "display" | "input" | "net"))
    }) {
        return Err(bad(r.last));
    }
    let license = r.need("license")?;
    let size = decimal(r.need("size")?).ok_or(bad(r.last))?;
    let sha256 = r.need("sha256")?;
    if !hex64(sha256) {
        return Err(bad(r.last));
    }
    let recipe = r.need("recipe")?;
    if !hex64(recipe) {
        return Err(bad(r.last));
    }
    let file = r.need("file")?;
    if !location(file) {
        return Err(bad(r.last));
    }
    let source = r.maybe("source")?;
    if source.is_some_and(|v| !location(v)) {
        return Err(bad(r.last));
    }
    let summary = r.need("summary")?;
    if summary.len() > 80 || !summary.is_ascii() {
        return Err(bad(r.last));
    }
    // What follows the entry: nothing, or the empty line before the next.
    let mut peek = r.lines.clone();
    if let Some((n, line)) = peek.next_line().map_err(bad)?
        && !line.is_empty()
    {
        return Err(refused(&r.optional, n, line));
    }
    Ok(Entry {
        name,
        version,
        provides,
        depends,
        needs,
        license,
        size,
        sha256,
        recipe,
        file,
        source,
        summary,
    })
}

impl<'a> Index<'a> {
    pub fn parse(text: &'a str) -> Result<Index<'a>, Error> {
        let bad = Error::BadIndex;
        let mut lines = Lines::new(text, LINE_MAX);
        let mut optional = block(&HEADER_KEYS);
        // The value of the next field of the header and the number of its line.
        let mut head = |lines: &mut Lines<'a>, key: &str| -> Result<(&'a str, u32), Error> {
            let Some((n, line)) = lines.next_line().map_err(bad)? else {
                return Err(bad(lines.number() + 1));
            };
            let value = field(line, key).ok_or_else(|| refused(&optional, n, line))?;
            skip(&mut optional, lines)?;
            Ok((value, n))
        };
        let (format, n) = head(&mut lines, "format")?;
        if format != "1" {
            return Err(bad(n));
        }
        let (repository, n) = head(&mut lines, "repository")?;
        if !repository_ok(repository) {
            return Err(bad(n));
        }
        let (series, n) = head(&mut lines, "series")?;
        if !series
            .split_once('.')
            .is_some_and(|(a, b)| decimal(a).is_some() && decimal(b).is_some())
        {
            return Err(bad(n));
        }
        let (arch, n) = head(&mut lines, "arch")?;
        if arch != "aarch64" {
            return Err(bad(n));
        }
        let (serial, n) = head(&mut lines, "serial")?;
        let serial = decimal(serial).ok_or(bad(n))?;
        let (expires, n) = head(&mut lines, "expires")?;
        let expires = time::parse(expires).ok_or(bad(n))?;
        match lines.next_line().map_err(bad)? {
            Some((_, "")) => {}
            Some((n, line)) => return Err(refused(&optional, n, line)),
            None => return Err(bad(lines.number() + 1)),
        }
        // The entries start where the header's optional lines let them.
        let body = lines.rest();
        let mut count = 0;
        let mut previous: Option<&str> = None;
        loop {
            let mut ahead = lines.clone();
            if ahead.next_line().map_err(bad)?.is_none() {
                break;
            }
            let start = lines.number() + 1;
            let entry = read_entry(&mut lines)?;
            if previous.is_some_and(|p| {
                if cfg!(feature = "break-index-repeats") {
                    p > entry.name
                } else {
                    p >= entry.name
                }
            }) {
                return Err(bad(start));
            }
            previous = Some(entry.name);
            count += 1;
            // After an entry: the end, or one empty line and another entry.
            match lines.next_line().map_err(bad)? {
                None => break,
                Some((_, "")) => {
                    let mut ahead = lines.clone();
                    if ahead.next_line().map_err(bad)?.is_none() {
                        return Err(bad(lines.number()));
                    }
                }
                Some((n, _)) => return Err(bad(n)),
            }
        }
        Ok(Index {
            header: Header {
                repository,
                series,
                arch,
                serial,
                expires,
            },
            body,
            count,
        })
    }

    pub fn len(&self) -> u32 {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn entries(&self) -> impl Iterator<Item = Entry<'a>> {
        let mut lines = Lines::new(self.body, LINE_MAX);
        let mut left = self.count;
        core::iter::from_fn(move || {
            if left == 0 {
                return None;
            }
            left -= 1;
            let entry = read_entry(&mut lines).expect("parse checked every entry");
            let _ = lines.next_line();
            Some(entry)
        })
    }

    /// The entry named `name`.
    pub fn find(&self, name: &str) -> Option<Entry<'a>> {
        self.entries().find(|e| e.name == name)
    }
}

/// The text of an index; the entries may come in any order. The result is
/// read back.
#[cfg(any(test, feature = "write"))]
pub fn write(header: &Header<'_>, entries: &[Entry<'_>]) -> Result<alloc::string::String, Error> {
    use alloc::format;
    let mut sorted = entries.to_vec();
    sorted.sort_by(|a, b| a.name.cmp(b.name));
    let mut buf = [0u8; time::TEXT_LEN];
    let expires = time::format(header.expires, &mut buf).ok_or(Error::BadTime)?;
    let mut out = format!(
        "format 1\nrepository {}\nseries {}\narch {}\nserial {}\nexpires {expires}\n\n",
        header.repository, header.series, header.arch, header.serial
    );
    for (i, e) in sorted.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let mut put = |key: &str, v: &str| out.push_str(&format!("{key} {v}\n"));
        put("name", e.name);
        put("version", e.version);
        for (key, v) in [
            ("provides", e.provides),
            ("depends", e.depends),
            ("needs", e.needs),
        ] {
            if let Some(v) = v {
                put(key, v);
            }
        }
        put("license", e.license);
        put("size", &format!("{}", e.size));
        put("sha256", e.sha256);
        put("recipe", e.recipe);
        put("file", e.file);
        if let Some(s) = e.source {
            put("source", s);
        }
        put("summary", e.summary);
    }
    Index::parse(&out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use alloc::vec::Vec;

    const D: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn entry<'a>(name: &'a str, file: &'a str) -> Entry<'a> {
        Entry {
            name,
            version: "1.0-1",
            provides: None,
            depends: None,
            needs: None,
            license: "MIT OR Apache-2.0",
            size: 4096,
            sha256: D,
            recipe: D,
            file,
            source: None,
            summary: "A package",
        }
    }

    fn header() -> Header<'static> {
        Header {
            repository: "stafeto",
            series: "0.2",
            arch: "aarch64",
            serial: 1,
            expires: 1_796_428_800,
        }
    }

    fn sample() -> String {
        let mut doom = entry("doomgeneric", "doomgeneric-e257a095-1.stpkg");
        doom.provides = Some("doom");
        doom.depends = Some("freedoom");
        doom.needs = Some("display input");
        doom.source = Some("src/doomgeneric-e257a095-1-src.tar.xz");
        write(
            &header(),
            &[entry("freedoom", "freedoom-0.13-1.stpkg"), doom],
        )
        .unwrap()
    }

    #[test]
    fn write_read_write_gives_the_same_bytes() {
        let text = sample();
        assert!(text.starts_with("format 1\nrepository stafeto\nseries 0.2\narch aarch64\nserial 1\nexpires 2026-12-05T00:00:00Z\n\nname doomgeneric\n"));
        let idx = Index::parse(&text).unwrap();
        assert_eq!(idx.header, header());
        assert_eq!(idx.len(), 2);
        let entries: Vec<_> = idx.entries().collect();
        assert_eq!(entries[0].name, "doomgeneric");
        assert_eq!(entries[0].depends().collect::<Vec<_>>(), ["freedoom"]);
        assert_eq!(entries[1].source, None);
        assert_eq!(idx.find("freedoom"), Some(entries[1]));
        assert_eq!(write(&idx.header, &entries).unwrap(), text);
        let empty = write(&header(), &[]).unwrap();
        assert_eq!(Index::parse(&empty).unwrap().len(), 0);
    }

    fn refused(text: &str) -> u32 {
        match Index::parse(text) {
            Err(Error::BadIndex(n)) => n,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn mistakes_name_their_line() {
        let text = sample();
        // size and license swapped: the entry starts at line 8 with provides,
        // depends and needs, so license is expected on line 13.
        let a = "license MIT OR Apache-2.0\nsize 4096\n";
        let b = "size 4096\nlicense MIT OR Apache-2.0\n";
        assert_eq!(refused(&text.replacen(a, b, 1)), 13);
        // Names out of order, an empty line inside an entry, two empty lines.
        assert_eq!(refused(&text.replace("name freedoom", "name aaa")), 21);
        assert_eq!(refused(&text.replacen("serial 1\n", "serial 1\n\n", 1)), 6);
        assert_eq!(
            refused(&text.replace("\n\nname freedoom", "\n\n\nname freedoom")),
            21
        );
        assert_eq!(refused(&text.replacen("format 1", "format 2", 1)), 1);
        assert_eq!(refused(&text.replacen("arch aarch64", "arch x86", 1)), 4);
        assert_eq!(
            refused(&text.replacen("expires 2026-12-05T00:00:00Z", "expires 2026-12-05", 1)),
            6
        );
        assert_eq!(
            refused(&text.replacen("file freedoom-0.13-1.stpkg", "file ../x", 1)),
            27
        );
        assert_eq!(
            refused(&text.replacen("file freedoom-0.13-1.stpkg", "file /x", 1)),
            27
        );
        assert_eq!(refused(&(text.clone() + "\n")), 29);
        assert_eq!(refused(text.trim_end()), 28);
        assert_eq!(refused(&text.replacen("sha256 0123", "sha256 ABCD", 1)), 15);
        let long = alloc::format!("{}summary {}\n", &text[..text.len() - 18], "x".repeat(1030));
        assert_eq!(refused(&long), 28);
    }

    /// `text` with `lines` behind the first line that starts with `after`.
    fn behind(text: &str, after: &str, lines: &str) -> String {
        let at = text.find(after).unwrap();
        let end = at + text[at..].find('\n').unwrap() + 1;
        alloc::format!("{}{lines}{}", &text[..end], &text[end..])
    }

    #[test]
    fn unknown_optional_lines_are_skipped_in_every_block() {
        let plain = sample();
        let mut text = behind(&plain, "format ", "?head-first 1\n");
        text = behind(&text, "expires ", "?head-last some words\n?test-field no\n");
        // In the middle of an entry, before a field that may be left out, at
        // the end of an entry and at the end of the file.
        text = behind(&text, "version ", "?middle 1\n");
        text = behind(&text, "summary ", "?end 1\n");
        text = behind(&text, "name freedoom", "?middle 1\n");
        text.push_str("?end 1\n");
        let want = Index::parse(&plain).unwrap();
        let got = Index::parse(&text).unwrap();
        assert_eq!(got.header, want.header);
        assert_eq!(got.len(), 2);
        assert!(got.entries().eq(want.entries()));
        assert_eq!(got.find("freedoom"), want.find("freedoom"));
    }

    #[test]
    fn an_unknown_line_without_the_mark_is_refused_by_name() {
        let text = sample();
        for (after, line) in [("serial ", 6), ("version ", 10), ("summary ", 20)] {
            match Index::parse(&behind(&text, after, "later 1\n")) {
                Err(Error::UnknownField(n, name)) => {
                    assert_eq!((n, name.as_str()), (line, "later"));
                }
                other => panic!("{after}: {other:?}"),
            }
        }
        match Index::parse(&(text.clone() + "later 1\n")) {
            Err(Error::UnknownField(_, name)) => assert_eq!(name.as_str(), "later"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn mistakes_in_optional_lines_of_an_index_are_refused() {
        let text = sample();
        for after in ["serial ", "version ", "summary "] {
            for bad in [
                "?size 1\n?serial 1\n",
                "?a 1\n?a 1\n",
                "?A 1\n",
                "?a\n",
                "?test-field maybe\n",
            ] {
                // A field of the other kind of block is unknown here.
                let bad = match (after, bad) {
                    ("serial ", "?size 1\n?serial 1\n") => "?serial 1\n",
                    (_, "?size 1\n?serial 1\n") => "?size 1\n",
                    _ => bad,
                };
                assert!(
                    matches!(
                        Index::parse(&behind(&text, after, bad)),
                        Err(Error::BadIndex(_))
                    ),
                    "{after}: {bad}"
                );
            }
        }
        // Seventeen in one block; sixteen in each of two are fine.
        let many = |n: usize| {
            (0..n)
                .map(|i| alloc::format!("?k{i} 1\n"))
                .collect::<String>()
        };
        assert_eq!(refused(&behind(&text, "version ", &many(17))), 26);
        let two = behind(&behind(&text, "version ", &many(16)), "serial ", &many(16));
        assert!(Index::parse(&two).is_ok());
        // No entry starts with one.
        assert!(
            Index::parse(&text.replace("\n\nname freedoom", "\n\n?a 1\nname freedoom")).is_err()
        );
    }

    #[test]
    fn locations_are_relative_or_https() {
        let mut e = entry("a", "https://example.org/a.stpkg");
        e.source = Some("src/a.tar.xz");
        assert!(Index::parse(&write(&header(), &[e]).unwrap()).is_ok());
        for bad in ["/a", "a/../b", "a//b", "a b", "./a", "http://x/a"] {
            let mut e = entry("a", bad);
            e.source = None;
            assert!(write(&header(), &[e]).is_err(), "{bad}");
        }
    }
}
