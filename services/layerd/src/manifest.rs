// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The MANIFEST of a frozen layer (`/.layers/NN.MANIFEST`), its INODES (`/.layers/NN.INODES`) and
//! the chain id. The MANIFEST is the exact image of the directory of the layer on the volume, one
//! line for each entry below the root of the layer:
//!
//! ```text
//! <sum or -> <size> <mode, 6 octal digits> <uid> <gid> <path>
//! ```
//!
//! The sum is the fs-verity digest of a file (`crate::verity`) in 64 hex digits of lower case; a
//! directory has `-`, size 0 and the type bits 040000 in its mode, a file has the bits 0100000.
//! The marks of deletion (`.wh.<name>`), the opaque marker and the files of links are lines of
//! plain files, as they lie on the volume. The path is absolute from the root of the layer and
//! last on the line, so a space in it breaks nothing; it has no empty component, no `.` and no
//! `..`, and no NUL or newline. The order is canonical: depth first, a directory before its
//! contents, the names of one directory in the order of their bytes, so two paths compare
//! component by component (`order`). INODES holds the number of each entry, 8 bytes, low byte
//! first, in the order of the lines. The root of a layer is the SHA-256 of the bytes of its
//! MANIFEST, and the chain id of the layer at the bottom of the main stack is its root; any other
//! layer has the SHA-256 of the text `sha256:<chain id of the parent in hex> sha256:<root in
//! hex>` (the form of OCI).

use core::cmp::Ordering;
use sha2::{Digest, Sha256};

/// The longest path of a line (`proto_layer::PATH_MAX`).
pub const PATH_MAX: usize = proto_layer::PATH_MAX;
/// The bytes of the longest line, with its newline: the sum, the numbers, the path.
pub const LINE_MAX: usize = 64 + 1 + 20 + 1 + 6 + 1 + 10 + 1 + 10 + 1 + PATH_MAX + 1;
/// The longest name of one component.
pub const NAME_MAX: usize = proto_data::NAME_MAX;
/// The type bits of the mode of a file and of a directory.
pub const TYPE_FILE: u32 = 0o100_000;
/// The levels of directories below the root of a layer.
const DEPTH: usize = 247;
pub const TYPE_DIR: u32 = 0o040_000;

/// One line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Line<'a> {
    /// The fs-verity digest of a file; `None` for a directory.
    pub sum: Option<[u8; 32]>,
    pub size: u64,
    /// The type bits and the permission bits.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub path: &'a [u8],
}

impl Line<'_> {
    pub fn is_dir(&self) -> bool {
        self.mode & 0o170_000 == TYPE_DIR
    }
}

/// Why a line was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A field is missing, malformed or out of range, or the line is too long.
    Field,
    /// The path is not an absolute path of plain components.
    Path,
    /// The mode is none of a file's and a directory's, or the sum, size and type disagree.
    Kind,
    /// A line that does not come after the one before it in the canonical order.
    Order,
    /// A line whose parent is not the last directory one level up.
    Parent,
}

const HEX: &[u8; 16] = b"0123456789abcdef";

pub fn hex_of(d: &[u8; 32], out: &mut [u8; 64]) {
    for (i, b) in d.iter().enumerate() {
        out[2 * i] = HEX[usize::from(b >> 4)];
        out[2 * i + 1] = HEX[usize::from(b & 15)];
    }
}

#[cfg(test)]
pub fn hex_of_string(d: &[u8; 32]) -> std::string::String {
    let mut out = [0u8; 64];
    hex_of(d, &mut out);
    std::string::String::from_utf8(out.to_vec()).unwrap_or_default()
}

fn unhex(text: &[u8]) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in text.chunks(2).enumerate() {
        let digit = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        };
        out[i] = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(out)
}

fn decimal(text: &[u8]) -> Option<u64> {
    if text.is_empty() || text.len() > 20 || (text.len() > 1 && text[0] == b'0') {
        return None;
    }
    let mut v: u64 = 0;
    for &c in text {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(u64::from(c - b'0'))?;
    }
    Some(v)
}

/// A path of plain components: absolute, at least one component, none empty, `.` or `..`, none
/// over `NAME_MAX`, no NUL and no newline, at most `PATH_MAX` bytes.
pub fn plain_path(path: &[u8]) -> bool {
    if path.len() < 2 || path.len() > PATH_MAX || path[0] != b'/' {
        return false;
    }
    if path.iter().any(|&c| c == 0 || c == b'\n') {
        return false;
    }
    path[1..]
        .split(|&c| c == b'/')
        .all(|part| !part.is_empty() && part.len() <= NAME_MAX && part != b"." && part != b"..")
}

/// The canonical order of two paths: component by component, a path before the paths it is the
/// parent of. The paths are plain (`plain_path`).
pub fn order(a: &[u8], b: &[u8]) -> Ordering {
    fn parts(p: &[u8]) -> impl Iterator<Item = &[u8]> {
        p.get(1..).unwrap_or(&[]).split(|&c| c == b'/')
    }
    parts(a).cmp(parts(b))
}

fn put(out: &mut [u8], at: &mut usize, bytes: &[u8]) -> Option<()> {
    out.get_mut(*at..*at + bytes.len())?.copy_from_slice(bytes);
    *at += bytes.len();
    Some(())
}

fn put_decimal(out: &mut [u8], at: &mut usize, mut v: u64) -> Option<()> {
    let mut digits = [0u8; 20];
    let mut n = 0;
    loop {
        digits[n] = b'0' + (v % 10) as u8;
        n += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    digits[..n].reverse();
    put(out, at, &digits[..n])
}

/// The text of `line` with its newline in `out`; the length. `None` when it does not fit, the
/// path is not plain or the line is not one `parse` takes.
pub fn render(line: &Line<'_>, out: &mut [u8]) -> Option<usize> {
    check(line).ok()?;
    let mut at = 0;
    match &line.sum {
        None => put(out, &mut at, b"-")?,
        Some(sum) => {
            let mut hex = [0u8; 64];
            hex_of(sum, &mut hex);
            put(out, &mut at, &hex)?
        }
    }
    put(out, &mut at, b" ")?;
    put_decimal(out, &mut at, line.size)?;
    put(out, &mut at, b" ")?;
    let mode = [
        b'0' + (line.mode >> 15 & 7) as u8,
        b'0' + (line.mode >> 12 & 7) as u8,
        b'0' + (line.mode >> 9 & 7) as u8,
        b'0' + (line.mode >> 6 & 7) as u8,
        b'0' + (line.mode >> 3 & 7) as u8,
        b'0' + (line.mode & 7) as u8,
    ];
    put(out, &mut at, &mode)?;
    put(out, &mut at, b" ")?;
    put_decimal(out, &mut at, u64::from(line.uid))?;
    put(out, &mut at, b" ")?;
    put_decimal(out, &mut at, u64::from(line.gid))?;
    put(out, &mut at, b" ")?;
    put(out, &mut at, line.path)?;
    put(out, &mut at, b"\n")?;
    Some(at)
}

fn check(line: &Line<'_>) -> Result<(), Error> {
    if !plain_path(line.path) {
        return Err(Error::Path);
    }
    if line.mode > 0o177_777 {
        return Err(Error::Kind);
    }
    match (line.mode & 0o170_000, line.sum) {
        (TYPE_DIR, None) if line.size == 0 => Ok(()),
        (TYPE_FILE, Some(_)) => Ok(()),
        _ => Err(Error::Kind),
    }
}

/// The line in `text`, which ends before its newline. The path borrows from `text`.
pub fn parse(text: &[u8]) -> Result<Line<'_>, Error> {
    if text.len() + 1 > LINE_MAX {
        return Err(Error::Field);
    }
    let mut parts = text.splitn(6, |&c| c == b' ');
    let (Some(sum), Some(size), Some(mode), Some(uid), Some(gid), Some(path)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(Error::Field);
    };
    let sum = if sum == b"-" {
        None
    } else {
        Some(unhex(sum).ok_or(Error::Field)?)
    };
    if mode.len() != 6 || !mode.iter().all(|c| (b'0'..=b'7').contains(c)) {
        return Err(Error::Field);
    }
    let mode = mode.iter().fold(0u32, |v, c| v << 3 | u32::from(c - b'0'));
    let word = |t: &[u8]| {
        decimal(t)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or(Error::Field)
    };
    let line = Line {
        sum,
        size: decimal(size).ok_or(Error::Field)?,
        mode,
        uid: word(uid)?,
        gid: word(gid)?,
        path,
    };
    check(&line)?;
    Ok(line)
}

/// What the start needs of a line that the check of the worker has passed: the kind, the owner, the
/// mode (the permission bits) and the path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quick<'a> {
    pub dir: bool,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub path: &'a [u8],
}

/// The line in `text` (before its newline) read in one pass over its fields and none over its
/// path: the worker has held the MANIFEST to the format and the order (`Reader`) and its hash to the
/// root COMPOSITION has, so the loop, which takes a few lines in each step of at most 0.9 B, does
/// not check them again; a line that is not of the form is `None`.
pub fn parse_quick(text: &[u8]) -> Option<Quick<'_>> {
    let mut at = if *text.first()? == b'-' { 1 } else { 64 };
    let field = |at: &mut usize| -> Option<(usize, usize)> {
        if *text.get(*at)? != b' ' {
            return None;
        }
        let from = *at + 1;
        let mut end = from;
        while *text.get(end)? != b' ' {
            end += 1;
        }
        *at = end;
        Some((from, end))
    };
    let _size = field(&mut at)?;
    let (m0, m1) = field(&mut at)?;
    let (u0, u1) = field(&mut at)?;
    let (g0, g1) = field(&mut at)?;
    let path = text.get(at + 1..)?;
    if m1 - m0 != 6 || path.first() != Some(&b'/') {
        return None;
    }
    let number = |a: usize, b: usize, radix: u32| -> Option<u32> {
        let mut v: u32 = 0;
        for &c in &text[a..b] {
            v = v
                .checked_mul(radix)?
                .checked_add(u32::from(c.wrapping_sub(b'0')))?;
        }
        Some(v)
    };
    let mode = number(m0, m1, 8)?;
    Some(Quick {
        dir: mode & 0o170_000 == TYPE_DIR,
        mode,
        uid: number(u0, u1, 10)?,
        gid: number(g0, g1, 10)?,
        path,
    })
}

/// The whole MANIFEST read as a list of lines in pieces: complete lines come out of the bytes that
/// arrive in any cut, each checked, and the order of the paths is held to the canonical one. A
/// line that spans two pieces is kept in the reader.
pub struct Reader {
    line: [u8; LINE_MAX],
    len: usize,
    /// The path of the line before, for the order.
    last: [u8; PATH_MAX],
    last_len: usize,
    /// The directories above the line being read: the path of the deepest, and the length of the
    /// path of the directory at each depth (index 0 is the root, of length 0), `deep` the deepest.
    dirs: [u8; PATH_MAX],
    dir_len: [u16; DEPTH + 1],
    deep: usize,
    /// The lines taken.
    pub lines: u64,
}

impl Reader {
    pub const fn new() -> Reader {
        Reader {
            line: [0; LINE_MAX],
            len: 0,
            last: [0; PATH_MAX],
            last_len: 0,
            dirs: [0; PATH_MAX],
            dir_len: [0; DEPTH + 1],
            deep: 0,
            lines: 0,
        }
    }

    pub fn reset(&mut self) {
        self.len = 0;
        self.last_len = 0;
        self.deep = 0;
        self.lines = 0;
    }

    /// Takes bytes from the front of `bytes` up to the end of the next line. `Ok(true)` when a
    /// line is complete (`line` gives it, and the next call forgets it); `Ok(false)` when the
    /// bytes ended inside a line. A line past `LINE_MAX` or out of order is an error.
    pub fn feed(&mut self, bytes: &mut &[u8]) -> Result<bool, Error> {
        if self.complete() {
            self.len = 0;
        }
        let end = bytes.iter().position(|&c| c == b'\n');
        let take = end.map_or(bytes.len(), |e| e + 1);
        if self.len + take > LINE_MAX {
            return Err(Error::Field);
        }
        self.line[self.len..self.len + take].copy_from_slice(&bytes[..take]);
        self.len += take;
        *bytes = &bytes[take..];
        if end.is_none() {
            return Ok(false);
        }
        let line = parse(&self.line[..self.len - 1])?;
        let path = line.path;
        if self.lines > 0 && order(&self.last[..self.last_len], path) != Ordering::Less {
            return Err(Error::Order);
        }
        // The parent is the last directory one level up: the lines come with the directory before
        // what it holds.
        let slash = path.iter().rposition(|&c| c == b'/').unwrap_or(0);
        let depth = path.iter().filter(|&&c| c == b'/').count();
        if depth > DEPTH {
            return Err(Error::Parent);
        }
        if depth > 1
            && (depth - 1 > self.deep
                || usize::from(self.dir_len[depth - 1]) != slash
                || self.dirs[..slash] != path[..slash])
        {
            return Err(Error::Parent);
        }
        if line.is_dir() {
            self.dirs[..path.len()].copy_from_slice(path);
            self.dir_len[depth] = path.len() as u16;
            self.deep = depth;
        }
        self.last[..path.len()].copy_from_slice(path);
        self.last_len = path.len();
        self.lines += 1;
        Ok(true)
    }

    fn complete(&self) -> bool {
        self.len > 0 && self.line[self.len - 1] == b'\n'
    }

    /// The line `feed` completed.
    pub fn line(&self) -> Option<Line<'_>> {
        if !self.complete() {
            return None;
        }
        parse(&self.line[..self.len - 1]).ok()
    }

    /// Whether the bytes fed end between lines.
    pub fn at_boundary(&self) -> bool {
        self.len == 0 || self.complete()
    }
}

impl Default for Reader {
    fn default() -> Self {
        Reader::new()
    }
}

#[cfg(test)]
std::thread_local! {
    /// The chain ids this thread hashed (a layer at the bottom has its root and hashes nothing).
    pub static CHAINS_HASHED: core::cell::Cell<u32> = const { core::cell::Cell::new(0) };
}

/// The chain id of a layer whose root is `root` over the layer whose chain id is `parent`
/// (`None` at the bottom of the main stack).
pub fn chain(parent: Option<&[u8; 32]>, root: &[u8; 32]) -> [u8; 32] {
    let Some(parent) = parent else {
        return *root;
    };
    #[cfg(test)]
    CHAINS_HASHED.with(|n| n.set(n.get() + 1));
    let mut text = [0u8; 7 + 64 + 1 + 7 + 64];
    let mut hex = [0u8; 64];
    text[..7].copy_from_slice(b"sha256:");
    hex_of(parent, &mut hex);
    text[7..71].copy_from_slice(&hex);
    text[71] = b' ';
    text[72..79].copy_from_slice(b"sha256:");
    hex_of(root, &mut hex);
    text[79..].copy_from_slice(&hex);
    Sha256::digest(text).into()
}

/// An INODES entry: 8 bytes, low byte first.
pub fn inode_bytes(ino: u64) -> [u8; 8] {
    ino.to_le_bytes()
}

pub fn inode_of(bytes: &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &[u8]) -> Line<'_> {
        Line {
            sum: Some([7; 32]),
            size: 12,
            mode: TYPE_FILE | 0o644,
            uid: 1000,
            gid: 100,
            path,
        }
    }

    fn dir(path: &[u8]) -> Line<'_> {
        Line {
            sum: None,
            size: 0,
            mode: TYPE_DIR | 0o755,
            uid: 0,
            gid: 0,
            path,
        }
    }

    fn rendered(l: &Line<'_>) -> Vec<u8> {
        let mut out = [0u8; LINE_MAX];
        let n = render(l, &mut out).unwrap();
        out[..n].to_vec()
    }

    #[test]
    fn a_line_goes_to_text_and_back() {
        for l in [
            file(b"/etc/hosts"),
            dir(b"/etc"),
            file(b"/a b/c  d"),
            Line {
                size: u64::MAX,
                uid: u32::MAX,
                gid: 0,
                ..file(b"/x")
            },
        ] {
            let text = rendered(&l);
            assert_eq!(*text.last().unwrap(), b'\n');
            assert_eq!(parse(&text[..text.len() - 1]).unwrap(), l);
        }
        let text = rendered(&dir(b"/etc"));
        assert_eq!(text, b"- 0 040755 0 0 /etc\n");
        let text = rendered(&file(b"/a b"));
        assert_eq!(
            text,
            format!("{} 12 100644 1000 100 /a b\n", "07".repeat(32)).into_bytes()
        );
    }

    #[test]
    fn the_quick_parse_reads_what_the_start_needs_of_a_line_the_strict_one_took() {
        for l in [file(b"/etc/hosts"), dir(b"/etc"), file(b"/a b/c  d")] {
            let text = rendered(&l);
            let q = parse_quick(&text[..text.len() - 1]).unwrap();
            assert_eq!(
                (q.dir, q.mode, q.uid, q.gid, q.path),
                (l.is_dir(), l.mode, l.uid, l.gid, l.path)
            );
        }
        assert!(parse_quick(b"").is_none());
        assert!(parse_quick(b"- 0 040755 0 0 etc").is_none());
        assert!(parse_quick(b"- 0 40755 0 0 /etc").is_none());
        assert!(parse_quick(b"- 0 040755 0").is_none());
    }

    #[test]
    fn every_malformed_line_is_refused() {
        let sum = "07".repeat(32);
        let bad: Vec<(String, Error)> = vec![
            (String::new(), Error::Field),
            ("- 0 040755 0 0".into(), Error::Field),
            ("- 0 040755 0 0 ".into(), Error::Path),
            ("- 0 040755 0 0 etc".into(), Error::Path),
            ("- 0 040755 0 0 /".into(), Error::Path),
            ("- 0 040755 0 0 /a//b".into(), Error::Path),
            ("- 0 040755 0 0 /a/./b".into(), Error::Path),
            ("- 0 040755 0 0 /a/../b".into(), Error::Path),
            ("- 0 040755 0 0 /a/".into(), Error::Path),
            ("- 00 040755 0 0 /a".into(), Error::Field),
            ("- 0 40755 0 0 /a".into(), Error::Field),
            ("- 0 0407555 0 0 /a".into(), Error::Field),
            ("- 0 040758 0 0 /a".into(), Error::Field),
            ("- 0 040755 01 0 /a".into(), Error::Field),
            ("- 0 040755 0 4294967296 /a".into(), Error::Field),
            ("- 0 040755  0 0 /a".into(), Error::Field),
            ("- 5 040755 0 0 /a".into(), Error::Kind),
            (format!("{sum} 0 040755 0 0 /a"), Error::Kind),
            ("- 0 100644 0 0 /a".into(), Error::Kind),
            (format!("{sum} 3 120777 0 0 /a"), Error::Kind),
            (format!("{} 3 100644 0 0 /a", "0A".repeat(32)), Error::Field),
            (format!("{} 3 100644 0 0 /a", "07".repeat(31)), Error::Field),
        ];
        for (text, error) in bad {
            let got = parse(text.as_bytes());
            assert_eq!(got, Err(error), "{text:?}");
        }
        let long = format!("- 0 040755 0 0 /{}", "a".repeat(PATH_MAX));
        assert_eq!(parse(long.as_bytes()), Err(Error::Path));
        let name = format!("- 0 040755 0 0 /{}", "a".repeat(NAME_MAX + 1));
        assert_eq!(parse(name.as_bytes()), Err(Error::Path));
        assert_eq!(render(&file(b"/a\nb"), &mut [0; 600]), None);
        assert_eq!(render(&file(b"/a"), &mut [0; 10]), None);
    }

    /// The paths of a tree, sorted component by component by the test's own rule: split, compare
    /// the vectors of names.
    fn sorted_by_components(mut paths: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        paths.sort_by(|a, b| {
            let split = |p: &Vec<u8>| -> Vec<Vec<u8>> {
                p[1..].split(|&c| c == b'/').map(<[u8]>::to_vec).collect()
            };
            split(a).cmp(&split(b))
        });
        paths
    }

    #[test]
    fn the_order_is_component_by_component_and_not_byte_by_byte() {
        let paths: Vec<Vec<u8>> = [
            "/a", "/a/b", "/a/b/c", "/a-b", "/a.b", "/a/z", "/b", "/a b", "/a/b-c", "/A", "/a0",
        ]
        .iter()
        .map(|p| p.as_bytes().to_vec())
        .collect();
        let want = sorted_by_components(paths.clone());
        let mut got = paths;
        got.sort_by(|a, b| order(a, b));
        assert_eq!(got, want);
        // A directory comes before its contents, and its contents before the next name that
        // sorts after it as bytes (`-` is below `/`).
        let at = |p: &str| got.iter().position(|x| x == p.as_bytes()).unwrap();
        assert!(at("/a") < at("/a/b"));
        assert!(at("/a/z") < at("/a b"));
        assert!(at("/a/z") < at("/a-b"));
        assert_eq!(order(b"/a", b"/a"), Ordering::Equal);
    }

    #[test]
    fn a_reader_takes_lines_in_pieces_and_refuses_the_wrong_order() {
        let lines = [dir(b"/a"), file(b"/a/b"), file(b"/a-b"), dir(b"/c")];
        let mut text = Vec::new();
        for l in &lines {
            text.extend(rendered(l));
        }
        for piece in [1usize, 7, 64, 4096] {
            let mut r = Reader::new();
            let mut got = 0;
            for chunk in text.chunks(piece) {
                let mut rest = chunk;
                while !rest.is_empty() {
                    if r.feed(&mut rest).unwrap() {
                        assert_eq!(r.line().unwrap(), lines[got]);
                        got += 1;
                    }
                }
            }
            assert_eq!(got, lines.len());
            assert!(r.at_boundary());
            assert_eq!(r.lines, 4);
        }
        // Two lines in the other order, the same path twice, and a line too long.
        for wrong in [
            [rendered(&file(b"/b")), rendered(&file(b"/a"))].concat(),
            [rendered(&file(b"/a")), rendered(&file(b"/a"))].concat(),
            [rendered(&file(b"/a-b")), rendered(&dir(b"/a"))].concat(),
        ] {
            let mut r = Reader::new();
            let mut rest = &wrong[..];
            let mut failed = None;
            while !rest.is_empty() {
                if let Err(e) = r.feed(&mut rest) {
                    failed = Some(e);
                    break;
                }
            }
            assert_eq!(failed, Some(Error::Order));
        }
        // A line whose parent directory is not there, or is the wrong one.
        for wrong in [
            [rendered(&file(b"/a/b"))].concat(),
            [
                rendered(&dir(b"/a")),
                rendered(&dir(b"/c")),
                rendered(&file(b"/c/x/y")),
            ]
            .concat(),
            [
                rendered(&dir(b"/a")),
                rendered(&dir(b"/b")),
                rendered(&file(b"/b/f")),
                rendered(&file(b"/b/f/g")),
            ]
            .concat(),
        ] {
            let mut r = Reader::new();
            let mut rest = &wrong[..];
            let mut failed = None;
            while !rest.is_empty() {
                if let Err(e) = r.feed(&mut rest) {
                    failed = Some(e);
                    break;
                }
            }
            assert_eq!(failed, Some(Error::Parent));
        }
        let mut r = Reader::new();
        let long = vec![b'x'; LINE_MAX + 1];
        let mut rest = &long[..];
        assert_eq!(r.feed(&mut rest), Err(Error::Field));
    }

    #[test]
    fn the_chain_of_the_bottom_layer_is_its_root_and_the_others_hash_the_text() {
        let root0 = [1u8; 32];
        let root1 = [2u8; 32];
        assert_eq!(chain(None, &root0), root0);
        let c1 = chain(Some(&root0), &root1);
        // Worked out by hand: SHA-256 of the text `sha256:` + 64 times `01` + ` sha256:` + 64
        // times `02`.
        let want =
            unhex(b"ad00036de6f26a309d173ace61d4a45573a1658ab0ff36e3858c3dbee3c5ded8").unwrap();
        assert_eq!(c1, want);
        // A different parent or root gives another chain id.
        assert_ne!(chain(Some(&root1), &root0), c1);
        assert_ne!(chain(Some(&root0), &root0), c1);
        assert_eq!(
            inode_of(&inode_bytes(0x0102_0304_0506_0708)),
            Some(0x0102_0304_0506_0708)
        );
        assert_eq!(inode_bytes(1), [1, 0, 0, 0, 0, 0, 0, 0]);
    }
}
