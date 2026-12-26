// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The file `meta` of a package: UTF-8 text, one `key value` line per key,
//! these keys in this order, each once. A list with no members is written
//! `-`. No other key without a mark, no other order, no empty value, no
//! space at the end of a line, a newline at the end of the file, 512 bytes a
//! line. After any line may stand optional lines `?key value`
//! (docs/packages.md, "Optional fields").
//!
//! ```text
//! name doomgeneric
//! version e257a09527062bfb986b6e5e0780839b6cbd5b71
//! release 1
//! arch aarch64
//! series 0.2
//! license GPL-2.0-or-later
//! depends freedoom
//! provides doom
//! needs display input
//! summary Doom engine (Doomgeneric)
//! url https://github.com/ozkl/doomgeneric/archive/e257a095.tar.gz
//! sha256 <64 hex digits: the source>
//! recipe <64 hex digits>
//! commit <40 hex digits: the commit of stafeto that built it>
//! relibc pin-<8 hex digits> | -
//! size <total length of the content files, bytes>
//! ```

use crate::Error;
use crate::text::{Fields, Lines, OPTIONAL, Optional, Refused, decimal, field, names_ok};

pub const LINE_MAX: usize = 512;
/// `meta` is at most this long.
pub const FILE_MAX: usize = 4096;
const KEYS: [&str; 16] = [
    "name", "version", "release", "arch", "series", "license", "depends", "provides", "needs",
    "summary", "url", "sha256", "recipe", "commit", "relibc", "size",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Meta<'a> {
    pub name: &'a str,
    pub version: &'a str,
    pub release: &'a str,
    pub arch: &'a str,
    pub series: &'a str,
    pub license: &'a str,
    pub depends: &'a str,
    pub provides: &'a str,
    pub needs: &'a str,
    pub summary: &'a str,
    pub url: &'a str,
    pub sha256: &'a str,
    pub recipe: &'a str,
    pub commit: &'a str,
    pub relibc: &'a str,
    pub size: u64,
}

/// The first eight characters of a version made of a commit hash, else the
/// version: what the file names of packages and the lines of `pkg` show.
pub fn short_version(version: &str) -> &str {
    if version.len() == 40 && version.bytes().all(|b| b.is_ascii_hexdigit()) {
        &version[..8]
    } else {
        version
    }
}

/// The members of a list value (`-` is none).
pub fn list(value: &str) -> impl Iterator<Item = &str> {
    value.split(' ').filter(|w| *w != "-")
}

fn hex(v: &str, n: usize) -> bool {
    v.len() == n
        && v.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn valid(key: &str, v: &str) -> bool {
    match key {
        "name" => crate::text::package_name(v),
        "version" => {
            !v.is_empty()
                && v.len() <= 96
                && v.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._+~-".contains(&c))
        }
        "release" => decimal(v).is_some(),
        "arch" => v == "aarch64",
        "series" => v
            .split_once('.')
            .is_some_and(|(a, b)| decimal(a).is_some() && decimal(b).is_some()),
        "license" => v.is_ascii(),
        "depends" | "provides" => names_ok(v),
        "needs" => {
            v == "-"
                || v.split(' ')
                    .all(|w| matches!(w, "display" | "input" | "net"))
        }
        "summary" => v.len() <= 80 && v.is_ascii() && !v.contains('"'),
        "url" => v.starts_with("https://") && !v.contains(' '),
        "sha256" | "recipe" => hex(v, 64),
        "commit" => hex(v, 40),
        "relibc" => v == "-" || v.strip_prefix("pin-").is_some_and(|h| hex(h, 8)),
        "size" => decimal(v).is_some(),
        _ => false,
    }
}

impl<'a> Meta<'a> {
    pub fn parse(text: &'a str) -> Result<Meta<'a>, Error> {
        let mut lines = Lines::new(text, LINE_MAX);
        let mut values = [""; 16];
        let mut optional = Optional::new(Fields {
            plain: &KEYS,
            optional: OPTIONAL,
        });
        let mut size_at = 0;
        let skip = |optional: &mut Optional<'a>, lines: &mut Lines<'a>| {
            optional
                .skip(lines)
                .map_err(|Refused::Line(n)| Error::BadMeta(n))
        };
        for (slot, key) in values.iter_mut().zip(KEYS) {
            let (n, line) = match lines.next_line() {
                Ok(Some(l)) => l,
                Ok(None) => return Err(Error::BadMeta(lines.number() + 1)),
                Err(n) => return Err(Error::BadMeta(n)),
            };
            let v = field(line, key).filter(|v| valid(key, v)).ok_or_else(|| {
                match optional.unknown(line) {
                    Some(name) => Error::UnknownField(n, name),
                    None => Error::BadMeta(n),
                }
            })?;
            *slot = v;
            size_at = n;
            skip(&mut optional, &mut lines)?;
        }
        match lines.next_line() {
            Ok(None) => {}
            Ok(Some((n, line))) => {
                return Err(match optional.unknown(line) {
                    Some(name) => Error::UnknownField(n, name),
                    None => Error::BadMeta(n),
                });
            }
            Err(n) => return Err(Error::BadMeta(n)),
        }
        let [
            name,
            version,
            release,
            arch,
            series,
            license,
            depends,
            provides,
            needs,
            summary,
            url,
            sha256,
            recipe,
            commit,
            relibc,
            size,
        ] = values;
        Ok(Meta {
            name,
            version,
            release,
            arch,
            series,
            license,
            depends,
            provides,
            needs,
            summary,
            url,
            sha256,
            recipe,
            commit,
            relibc,
            size: decimal(size).ok_or(Error::BadMeta(size_at))?,
        })
    }

    /// The text of `meta`; `parse` reads it back.
    #[cfg(any(test, feature = "write"))]
    pub fn to_text(&self) -> Result<alloc::string::String, Error> {
        let size = alloc::format!("{}", self.size);
        let values = [
            self.name,
            self.version,
            self.release,
            self.arch,
            self.series,
            self.license,
            self.depends,
            self.provides,
            self.needs,
            self.summary,
            self.url,
            self.sha256,
            self.recipe,
            self.commit,
            self.relibc,
            &size,
        ];
        let mut out = alloc::string::String::new();
        for (key, v) in KEYS.iter().zip(values) {
            out.push_str(&alloc::format!("{key} {v}\n"));
        }
        Meta::parse(&out)?;
        Ok(out)
    }
}

#[cfg(test)]
pub(crate) fn sample() -> Meta<'static> {
    Meta {
        name: "doomgeneric",
        version: "e257a09527062bfb986b6e5e0780839b6cbd5b71",
        release: "1",
        arch: "aarch64",
        series: "0.2",
        license: "GPL-2.0-or-later",
        depends: "freedoom",
        provides: "doom",
        needs: "display input",
        summary: "Doom engine (Doomgeneric)",
        url: "https://github.com/ozkl/doomgeneric/archive/e257a09527062bfb986b6e5e0780839b6cbd5b71.tar.gz",
        sha256: "26f8f60daa6c6e4d3c01e5eac9fb700d592dede803d13ac848154ff356b2a2e7",
        recipe: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        commit: "43e5fdb5aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        relibc: "pin-0a1b2c3d",
        size: 1234,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn a_commit_version_is_short_and_any_other_stays() {
        assert_eq!(
            short_version("e257a09527062bfb986b6e5e0780839b6cbd5b71"),
            "e257a095"
        );
        assert_eq!(short_version("1.37.0"), "1.37.0");
        // 40 characters that are not all hexadecimal digits.
        let odd = "g257a09527062bfb986b6e5e0780839b6cbd5b71";
        assert_eq!(short_version(odd), odd);
    }

    #[test]
    fn meta_round_trips() {
        let text = sample().to_text().unwrap();
        assert_eq!(Meta::parse(&text), Ok(sample()));
        assert!(text.starts_with("name doomgeneric\nversion e257"));
        assert_eq!(
            list("display input").collect::<Vec<_>>(),
            ["display", "input"]
        );
        assert_eq!(list("-").count(), 0);
    }

    #[test]
    fn mistakes_name_their_line() {
        let good = sample().to_text().unwrap();
        let line_of = |bad: &str| match Meta::parse(bad) {
            Err(Error::BadMeta(n)) => n,
            other => panic!("{other:?}"),
        };
        // Two lines swapped.
        let l: Vec<&str> = good.lines().collect();
        let mut swapped = l.clone();
        swapped.swap(2, 3);
        assert_eq!(line_of(&(swapped.join("\n") + "\n")), 3);
        // An unknown key, an empty value, a trailing space, no final newline.
        assert_eq!(line_of(&good.replace("release 1\n", "release \n")), 3);
        assert_eq!(line_of(&good.replace("release 1\n", "release 1 \n")), 3);
        assert_eq!(line_of(good.trim_end()), 16);
        assert_eq!(
            line_of(&good.replace("needs display input", "needs sound")),
            9
        );
        assert_eq!(line_of(&good.replace("release 1", "release 01")), 3);
        assert_eq!(line_of(&good.replace("arch aarch64", "arch x86")), 4);
        assert_eq!(
            line_of(&good.replace(
                "name doomgeneric",
                &alloc::format!("name {}", "a".repeat(600))
            )),
            1
        );
        assert_eq!(
            line_of(&good.replace("relibc pin-0a1b2c3d", "relibc pin-0A1B2C3D")),
            15
        );
    }

    fn unknown(text: &str) -> (u32, alloc::string::String) {
        match Meta::parse(text) {
            Err(Error::UnknownField(n, name)) => (n, name.as_str().into()),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_unknown_optional_line_is_skipped_and_one_without_the_mark_is_refused() {
        let good = sample().to_text().unwrap();
        let middle = good.replace("release 1\n", "release 1\n?later some words\n");
        assert_eq!(Meta::parse(&middle), Ok(sample()));
        let end = good.clone() + "?later 1\n?other 2\n?test-field yes\n";
        assert_eq!(Meta::parse(&end), Ok(sample()));
        assert_eq!(
            unknown(&middle.replace("?later", "later")),
            (4, "later".into())
        );
        assert_eq!(unknown(&(good.clone() + "extra 1\n")), (17, "extra".into()));
        assert_eq!(
            unknown(&good.replace("release 1", "relase 1")),
            (3, "relase".into())
        );
    }

    #[test]
    fn mistakes_in_optional_lines_are_refused() {
        let good = sample().to_text().unwrap();
        let refused = |tail: &str| match Meta::parse(&(good.clone() + tail)) {
            Err(Error::BadMeta(n)) => n,
            other => panic!("{tail}: {other:?}"),
        };
        // A field written without the mark takes none.
        assert_eq!(refused("?size 1\n"), 17);
        // One key twice, known or not.
        assert_eq!(refused("?later 1\n?later 2\n"), 18);
        for bad in [
            "?Later 1\n",
            "?la_ter 1\n",
            "? 1\n",
            "?abcdefghijklmnopqrstuvwxyz0123456 1\n",
            "?later\n",
            "?later \n",
            "?later  1\n",
            "?test-field maybe\n",
        ] {
            assert_eq!(refused(bad), 17, "{bad}");
        }
        let many = |n: usize| {
            (0..n)
                .map(|i| alloc::format!("?k{i} 1\n"))
                .collect::<alloc::string::String>()
        };
        assert_eq!(Meta::parse(&(good.clone() + &many(16))), Ok(sample()));
        assert_eq!(refused(&many(17)), 33);
        // No file starts with one.
        assert_eq!(
            Meta::parse(&alloc::format!("?later 1\n{good}")),
            Err(Error::BadMeta(1))
        );
    }
}
