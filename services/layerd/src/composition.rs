// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The COMPOSITION file, version 2: the one point of commit of the layers of a volume
//! (`/.layers/COMPOSITION`). It is text, strict, and a file the service does not understand is
//! refused whole:
//!
//! ```text
//! STAFLAYR 2
//! next 01
//! ino 1
//! lower -
//! layer 00 live unsealed - - - ok 0 0 -
//! ```
//!
//! The first four lines come in this order, once each: `next NN` (two digits) is the number the
//! next layer gets, `ino N` (decimal, no leading zero) the counter of the numbers of the files the
//! service creates (below 2^62), `lower` the digest of the lower set at the last freeze (64 hex
//! digits in lower case) or `-`. Then come the layers, bottom up, one line each:
//! `layer NN <live|frozen|deferred|squash|removing> <sealed|unsealed> <root|-> <chain|-> <parent
//! NN|-> <ok|damaged> <time> <bytes> <note|->`. A sealed layer has a root and a chain id, an
//! unsealed one has `-` for both. The parent is the number of a layer on an earlier line (the
//! layer below it) or `-`. The time is in seconds of the Unix epoch, the bytes the sum of the sizes
//! of the files of the layer (0 while it is unsealed), the note up to `NOTE_MAX` bytes in lower
//! case hex or `-`. Exactly one layer is live and at most one is `squash` (the target of a
//! SQUASH under way), a number appears once, at most `MAX_LAYERS` layers that are not `squash` and
//! `MAX_LINES` lines in all, every line ends with one newline, fields are separated by one space,
//! and any other line, any other order and any trailing byte is an error.
//!
//! Version 1 (`layer NN <state> <sealed> <root> <chain>`, states `live`, `frozen` and `deferred`)
//! reads into the same structure: the parent of a layer is the layer on the line before it, the
//! layer is `ok`, its time and bytes are 0 and it has no note. The service writes version 2 at its
//! next change.

use proto_layer::{LAYERS_MAX, NUMBER_MAX};

/// The layers a volume holds (those a SQUASH in progress does not count).
pub const MAX_LAYERS: usize = LAYERS_MAX;
/// The lines of layers: the layers held and the target of a SQUASH.
pub const MAX_LINES: usize = LAYERS_MAX + 1;
/// The bytes of the longest COMPOSITION file.
pub const MAX_TEXT: usize = 8192;
/// The longest note of a layer, in bytes.
pub const NOTE_MAX: usize = 63;
const MAGIC_1: &[u8] = b"STAFLAYR 1";
const MAGIC_2: &[u8] = b"STAFLAYR 2";
/// The counter of the numbers stays below this bit, which the numbers of the service carry.
const INO_LIMIT: u64 = 1 << 62;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Live,
    Frozen,
    Deferred,
    /// The target of a SQUASH under way.
    Squash,
    /// A layer whose files are being deleted.
    Removing,
}

/// The note of a layer: up to `NOTE_MAX` bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Note {
    bytes: [u8; NOTE_MAX],
    len: u8,
}

impl Note {
    pub const NONE: Note = Note {
        bytes: [0; NOTE_MAX],
        len: 0,
    };

    /// The note of `text`, or `None` when it is longer than `NOTE_MAX`.
    pub fn new(text: &[u8]) -> Option<Note> {
        if text.len() > NOTE_MAX {
            return None;
        }
        let mut note = Note::NONE;
        note.bytes[..text.len()].copy_from_slice(text);
        note.len = text.len() as u8;
        Some(note)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layer {
    pub number: u8,
    pub state: State,
    pub sealed: bool,
    pub root: Option<[u8; 32]>,
    pub chain: Option<[u8; 32]>,
    /// The layer this one stands on.
    pub parent: Option<u8>,
    /// A check found the files of the layer differ from its manifest.
    pub damaged: bool,
    /// Seconds of the Unix epoch at the freeze (0 when unknown).
    pub time: u64,
    /// The sum of the sizes of the files (0 while unsealed).
    pub bytes: u64,
    pub note: Note,
}

/// Why a file was refused. The line is counted from 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The text does not end with a newline, holds a carriage return or a NUL, or is empty.
    Text,
    /// A line is not the one the order asks for.
    Line(usize),
    /// A field of a line is none of what the line takes.
    Field(usize),
    /// A layer number twice.
    Duplicate(usize),
    /// A number over 99, or not two digits.
    Number(usize),
    /// More than `MAX_LAYERS` layers.
    TooMany,
    /// No layer, or more than one, is live.
    Live,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Composition {
    pub next: u8,
    pub ino: u64,
    pub lower: Option<[u8; 32]>,
    layers: [Layer; MAX_LINES],
    count: usize,
}

const NONE: Layer = Layer {
    number: 0,
    state: State::Frozen,
    sealed: false,
    root: None,
    chain: None,
    parent: None,
    damaged: false,
    time: 0,
    bytes: 0,
    note: Note::NONE,
};

impl Composition {
    /// What a volume with no `/.layers` gets: the live layer 00 and the counter at 1.
    pub fn first() -> Composition {
        let mut layers = [NONE; MAX_LINES];
        layers[0] = Layer {
            state: State::Live,
            ..NONE
        };
        Composition {
            next: 1,
            ino: 1,
            lower: None,
            layers,
            count: 1,
        }
    }

    pub fn layers(&self) -> &[Layer] {
        &self.layers[..self.count]
    }

    /// The live layer: `parse` and `first` guarantee there is one.
    pub fn live(&self) -> &Layer {
        self.layers()
            .iter()
            .find(|l| l.state == State::Live)
            .unwrap_or(&self.layers[0])
    }

    /// The layer with the number `number`.
    pub fn layer(&self, number: u8) -> Option<&Layer> {
        self.layers().iter().find(|l| l.number == number)
    }

    /// Whether the composition holds a layer other than the live one.
    pub fn has_stack(&self) -> bool {
        self.layers().iter().any(|l| l.state != State::Live)
    }

    /// The layers that count against `MAX_LAYERS`: every one but the target of a SQUASH.
    pub fn held(&self) -> usize {
        self.layers()
            .iter()
            .filter(|l| l.state != State::Squash)
            .count()
    }

    /// The composition after a FREEZE at the time `time`: the live layer is frozen and unsealed,
    /// and a new live layer with the number `next` stands on it. `None` when the volume holds
    /// `MAX_LAYERS` layers already or the numbers are used up.
    pub fn frozen(&self, time: u64, note: Note) -> Option<Composition> {
        if self.held() >= MAX_LAYERS || u32::from(self.next) > NUMBER_MAX || self.count >= MAX_LINES
        {
            return None;
        }
        let mut c = *self;
        let live = c.layers[..c.count]
            .iter()
            .position(|l| l.state == State::Live)?;
        let below = c.layers[live].number;
        c.layers[live].state = State::Frozen;
        c.layers[live].time = time;
        c.layers[live].note = note;
        c.layers[c.count] = Layer {
            number: c.next,
            state: State::Live,
            parent: Some(below),
            ..NONE
        };
        c.count += 1;
        c.next += 1;
        Some(c)
    }

    /// The composition with the frozen layer `number` sealed: its root, chain id and bytes. `None`
    /// when no layer has the number.
    pub fn sealed(
        &self,
        number: u8,
        root: [u8; 32],
        chain: [u8; 32],
        bytes: u64,
    ) -> Option<Composition> {
        let mut c = *self;
        let l = c.layers[..c.count]
            .iter_mut()
            .find(|l| l.number == number)?;
        l.sealed = true;
        l.root = Some(root);
        l.chain = Some(chain);
        l.bytes = bytes;
        Some(c)
    }

    /// The composition with the layer `number` marked damaged or healthy.
    pub fn with_damaged(&self, number: u8, damaged: bool) -> Option<Composition> {
        let mut c = *self;
        c.layers[..c.count]
            .iter_mut()
            .find(|l| l.number == number)?
            .damaged = damaged;
        Some(c)
    }

    /// The composition after the start found that the manifest of the layer `from` does not match:
    /// that layer and every layer of the main stack above it (the frozen ones and the live one)
    /// become deferred, and a new empty live layer with the number `next` stands on the layer
    /// below `from`. `None` when `from` is no layer of the main stack, the volume holds
    /// `MAX_LAYERS` layers already or the numbers are used up.
    pub fn raised(&self, from: u8, time: u64) -> Option<Composition> {
        if self.held() >= MAX_LAYERS || u32::from(self.next) > NUMBER_MAX || self.count >= MAX_LINES
        {
            return None;
        }
        let mut c = *self;
        let at = c.layers[..c.count]
            .iter()
            .position(|l| l.number == from && matches!(l.state, State::Frozen | State::Live))?;
        let below = c.layers[at].parent;
        for l in &mut c.layers[at..c.count] {
            if matches!(l.state, State::Frozen | State::Live) {
                l.state = State::Deferred;
            }
        }
        c.layers[c.count] = Layer {
            number: c.next,
            state: State::Live,
            parent: below,
            time,
            ..NONE
        };
        c.count += 1;
        c.next += 1;
        Some(c)
    }

    pub fn parse(text: &[u8]) -> Result<Composition, Error> {
        if text.is_empty()
            || text.last() != Some(&b'\n')
            || text.contains(&0)
            || text.contains(&b'\r')
        {
            return Err(Error::Text);
        }
        let mut lines = text[..text.len() - 1].split(|&b| b == b'\n');
        let mut n = 0;
        let mut line = |n: &mut usize| {
            *n += 1;
            lines.next().ok_or(Error::Line(*n))
        };
        let version2 = match line(&mut n)? {
            MAGIC_1 => false,
            MAGIC_2 => true,
            _ => return Err(Error::Line(n)),
        };
        let next = {
            let l = line(&mut n)?;
            let v = l.strip_prefix(b"next ").ok_or(Error::Line(n))?;
            two_digits(v).ok_or(Error::Number(n))?
        };
        let ino = {
            let l = line(&mut n)?;
            let v = l.strip_prefix(b"ino ").ok_or(Error::Line(n))?;
            let v = decimal(v).ok_or(Error::Field(n))?;
            if v >= INO_LIMIT {
                return Err(Error::Field(n));
            }
            v
        };
        let lower = {
            let l = line(&mut n)?;
            let v = l.strip_prefix(b"lower ").ok_or(Error::Line(n))?;
            digest(v).ok_or(Error::Field(n))?
        };
        let mut layers = [NONE; MAX_LINES];
        let mut count = 0;
        let mut live = 0;
        let mut squash = 0;
        for l in lines {
            n += 1;
            let rest = l.strip_prefix(b"layer ").ok_or(Error::Line(n))?;
            if count == MAX_LINES {
                return Err(Error::TooMany);
            }
            let mut f = rest.split(|&b| b == b' ');
            let (Some(num), Some(state), Some(seal), Some(root), Some(chain)) =
                (f.next(), f.next(), f.next(), f.next(), f.next())
            else {
                return Err(Error::Field(n));
            };
            let extra = if version2 {
                let (Some(parent), Some(health), Some(time), Some(bytes), Some(note), None) =
                    (f.next(), f.next(), f.next(), f.next(), f.next(), f.next())
                else {
                    return Err(Error::Field(n));
                };
                Some((parent, health, time, bytes, note))
            } else if f.next().is_some() {
                return Err(Error::Field(n));
            } else {
                None
            };
            let number = two_digits(num).ok_or(Error::Number(n))?;
            if layers[..count].iter().any(|x| x.number == number) {
                return Err(Error::Duplicate(n));
            }
            let state = match state {
                b"live" => State::Live,
                b"frozen" => State::Frozen,
                b"deferred" => State::Deferred,
                b"squash" if version2 => State::Squash,
                b"removing" if version2 => State::Removing,
                _ => return Err(Error::Field(n)),
            };
            let sealed = match seal {
                b"sealed" => true,
                b"unsealed" => false,
                _ => return Err(Error::Field(n)),
            };
            let (root, chain) = (
                digest(root).ok_or(Error::Field(n))?,
                digest(chain).ok_or(Error::Field(n))?,
            );
            if sealed != root.is_some() || sealed != chain.is_some() {
                return Err(Error::Field(n));
            }
            match state {
                State::Live => {
                    live += 1;
                    if sealed {
                        return Err(Error::Field(n));
                    }
                }
                State::Squash => squash += 1,
                _ => {}
            }
            let mut layer = Layer {
                number,
                state,
                sealed,
                root,
                chain,
                // Version 1: the layer on the line before.
                parent: count.checked_sub(1).map(|i| layers[i].number),
                ..NONE
            };
            if let Some((parent, health, time, bytes, note)) = extra {
                layer.parent = match parent {
                    b"-" => None,
                    p => {
                        let p = two_digits(p).ok_or(Error::Number(n))?;
                        if !layers[..count].iter().any(|x| x.number == p) {
                            return Err(Error::Field(n));
                        }
                        Some(p)
                    }
                };
                layer.damaged = match health {
                    b"ok" => false,
                    b"damaged" => true,
                    _ => return Err(Error::Field(n)),
                };
                layer.time = decimal(time).ok_or(Error::Field(n))?;
                layer.bytes = decimal(bytes).ok_or(Error::Field(n))?;
                layer.note = note_of(note).ok_or(Error::Field(n))?;
            }
            layers[count] = layer;
            count += 1;
        }
        if live != 1 {
            return Err(Error::Live);
        }
        if squash > 1 || count - squash > MAX_LAYERS {
            return Err(Error::TooMany);
        }
        Ok(Composition {
            next,
            ino,
            lower,
            layers,
            count,
        })
    }

    /// The text of the composition (version 2); the bytes of `out` before the returned length.
    pub fn render(&self, out: &mut [u8; MAX_TEXT]) -> usize {
        let mut at = 0;
        let mut put = |bytes: &[u8]| {
            out[at..at + bytes.len()].copy_from_slice(bytes);
            at += bytes.len();
        };
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let put_digest = |put: &mut dyn FnMut(&[u8]), d: &Option<[u8; 32]>| match d {
            None => put(b"-"),
            Some(d) => {
                for b in d {
                    put(&[HEX[usize::from(b >> 4)], HEX[usize::from(b & 15)]]);
                }
            }
        };
        put(MAGIC_2);
        put(b"\nnext ");
        put(&two(self.next));
        put(b"\nino ");
        let mut buf = [0u8; 20];
        put(number(self.ino, &mut buf));
        put(b"\nlower ");
        put_digest(&mut put, &self.lower);
        put(b"\n");
        for l in self.layers() {
            put(b"layer ");
            put(&two(l.number));
            put(match l.state {
                State::Live => b" live ",
                State::Frozen => b" frozen ",
                State::Deferred => b" deferred ",
                State::Squash => b" squash ",
                State::Removing => b" removing ",
            });
            put(if l.sealed { b"sealed " } else { b"unsealed " });
            put_digest(&mut put, &l.root);
            put(b" ");
            put_digest(&mut put, &l.chain);
            put(b" ");
            match l.parent {
                None => put(b"-"),
                Some(p) => put(&two(p)),
            }
            put(if l.damaged { b" damaged " } else { b" ok " });
            put(number(l.time, &mut buf));
            put(b" ");
            put(number(l.bytes, &mut buf));
            put(b" ");
            if l.note.as_bytes().is_empty() {
                put(b"-");
            } else {
                for b in l.note.as_bytes() {
                    put(&[HEX[usize::from(b >> 4)], HEX[usize::from(b & 15)]]);
                }
            }
            put(b"\n");
        }
        at
    }
}

/// `-` for no note, or 2 to `2 * NOTE_MAX` lower case hex digits in pairs.
fn note_of(v: &[u8]) -> Option<Note> {
    if v == b"-" {
        return Some(Note::NONE);
    }
    if v.is_empty() || !v.len().is_multiple_of(2) || v.len() > 2 * NOTE_MAX {
        return None;
    }
    let mut out = [0u8; NOTE_MAX];
    for (i, pair) in v.chunks(2).enumerate() {
        let hex = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        };
        out[i] = hex(pair[0])? << 4 | hex(pair[1])?;
    }
    Note::new(&out[..v.len() / 2])
}

fn two(n: u8) -> [u8; 2] {
    [b'0' + n / 10, b'0' + n % 10]
}

fn number(mut v: u64, buf: &mut [u8; 20]) -> &[u8] {
    let mut at = buf.len();
    loop {
        at -= 1;
        buf[at] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    &buf[at..]
}

/// Exactly two digits, at most `NUMBER_MAX`.
fn two_digits(v: &[u8]) -> Option<u8> {
    match v {
        [a @ b'0'..=b'9', b @ b'0'..=b'9'] => {
            let n = (a - b'0') * 10 + (b - b'0');
            (u32::from(n) <= NUMBER_MAX).then_some(n)
        }
        _ => None,
    }
}

/// Decimal digits with no leading zero (0 alone is allowed), at most 19 of them.
fn decimal(v: &[u8]) -> Option<u64> {
    if v.is_empty() || v.len() > 19 || (v.len() > 1 && v[0] == b'0') {
        return None;
    }
    v.iter().try_fold(0u64, |acc, &b| match b {
        b'0'..=b'9' => Some(acc * 10 + u64::from(b - b'0')),
        _ => None,
    })
}

/// `-` for none, or 64 lower case hex digits.
fn digest(v: &[u8]) -> Option<Option<[u8; 32]>> {
    if v == b"-" {
        return Some(None);
    }
    if v.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in v.chunks(2).enumerate() {
        let hex = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        };
        out[i] = hex(pair[0])? << 4 | hex(pair[1])?;
    }
    Some(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(c: &Composition) -> std::vec::Vec<u8> {
        let mut out = [0u8; MAX_TEXT];
        let n = c.render(&mut out);
        out[..n].to_vec()
    }

    #[test]
    fn the_first_composition_renders_and_parses_back() {
        let first = Composition::first();
        let text = render(&first);
        assert_eq!(
            text,
            b"STAFLAYR 2\nnext 01\nino 1\nlower -\nlayer 00 live unsealed - - - ok 0 0 -\n"
        );
        assert_eq!(Composition::parse(&text), Ok(first));
        assert_eq!(first.live().number, 0);
        assert!(!first.has_stack());
    }

    fn full_text() -> std::string::String {
        let d1 = "ab".repeat(32);
        let d2 = "0f".repeat(32);
        std::format!(
            "STAFLAYR 2\nnext 07\nino 4096\nlower {d1}\n\
             layer 03 frozen sealed {d1} {d2} - ok 1790000000 4096 6d79206e6f7465\n\
             layer 05 live unsealed - - 03 ok 0 0 -\n\
             layer 06 deferred sealed {d2} {d1} 03 damaged 1790000100 17 -\n"
        )
    }

    #[test]
    fn a_stack_round_trips_with_its_digests_parents_and_notes() {
        let text = full_text();
        let c = Composition::parse(text.as_bytes()).unwrap();
        assert_eq!((c.next, c.ino), (7, 4096));
        assert_eq!(c.layers().len(), 3);
        assert_eq!(c.live().number, 5);
        assert!(c.has_stack());
        let l = c.layers();
        assert_eq!(l[0].root.unwrap()[0], 0xab);
        assert_eq!(l[0].parent, None);
        assert_eq!(l[0].note.as_bytes(), b"my note");
        assert_eq!(
            (l[0].time, l[0].bytes, l[0].damaged),
            (1_790_000_000, 4096, false)
        );
        assert_eq!((l[1].parent, l[2].parent), (Some(3), Some(3)));
        assert!(l[2].damaged);
        assert_eq!(l[2].state, State::Deferred);
        assert_eq!(render(&c), text.as_bytes());
    }

    #[test]
    fn a_version_1_file_reads_into_the_same_structure_and_is_written_as_version_2() {
        let d1 = "ab".repeat(32);
        let d2 = "0f".repeat(32);
        let v1 = std::format!(
            "STAFLAYR 1\nnext 07\nino 4096\nlower -\nlayer 03 frozen sealed {d1} {d2}\nlayer 05 live unsealed - -\n"
        );
        let c = Composition::parse(v1.as_bytes()).unwrap();
        let l = c.layers();
        assert_eq!((l[0].parent, l[1].parent), (None, Some(3)));
        for x in l {
            assert_eq!((x.damaged, x.time, x.bytes), (false, 0, 0));
            assert!(x.note.as_bytes().is_empty());
        }
        assert!(l[0].sealed && !l[1].sealed);
        let text = render(&c);
        assert!(text.starts_with(b"STAFLAYR 2\n"));
        assert_eq!(Composition::parse(&text), Ok(c));
        // The states of version 2 are not those of version 1.
        for state in ["squash", "removing"] {
            let bad = std::format!(
                "STAFLAYR 1\nnext 07\nino 1\nlower -\nlayer 03 {state} unsealed - -\nlayer 05 live unsealed - -\n"
            );
            assert_eq!(Composition::parse(bad.as_bytes()), Err(Error::Field(5)));
        }
        // And a version 1 line with the fields of version 2 is refused.
        let bad = "STAFLAYR 1\nnext 01\nino 1\nlower -\nlayer 00 live unsealed - - - ok 0 0 -\n";
        assert_eq!(Composition::parse(bad.as_bytes()), Err(Error::Field(5)));
    }

    fn head() -> &'static str {
        "STAFLAYR 2\nnext 09\nino 1\nlower -\n"
    }

    #[test]
    fn every_unknown_line_and_every_loose_form_is_refused() {
        let live = "layer 00 live unsealed - - - ok 0 0 -\n";
        let cases: [(std::string::String, Error); 16] = [
            ("".into(), Error::Text),
            ("STAFLAYR 2".into(), Error::Text),
            ("STAFLAYR 3\n".into(), Error::Line(1)),
            ("STAFLAYR 2\nino 1\n".into(), Error::Line(2)),
            ("STAFLAYR 2\nnext 1\n".into(), Error::Number(2)),
            ("STAFLAYR 2\nnext 100\n".into(), Error::Number(2)),
            ("STAFLAYR 2\nnext 01\nino 01\n".into(), Error::Field(3)),
            (
                "STAFLAYR 2\nnext 01\nino 4611686018427387904\n".into(),
                Error::Field(3),
            ),
            (
                "STAFLAYR 2\nnext 01\nino 1\nlower ABC\n".into(),
                Error::Field(4),
            ),
            (head().to_string(), Error::Live),
            (std::format!("{}{live}extra 1\n", head()), Error::Line(6)),
            (
                std::format!("{}{live}layer 00 frozen unsealed - - - ok 0 0 -\n", head()),
                Error::Duplicate(6),
            ),
            (
                std::format!("{}{live}layer 100 frozen unsealed - - - ok 0 0 -\n", head()),
                Error::Number(6),
            ),
            (std::format!("{}{live}next 02\n", head()), Error::Line(6)),
            // The parent is a layer on an earlier line.
            (
                std::format!("{}{live}layer 01 frozen unsealed - - 02 ok 0 0 -\n", head()),
                Error::Field(6),
            ),
            (
                std::format!("{}layer 01 frozen unsealed - - 00 ok 0 0 -\n{live}", head()),
                Error::Field(5),
            ),
        ];
        for (text, error) in cases {
            assert_eq!(Composition::parse(text.as_bytes()), Err(error), "{text:?}");
        }
        // Two live layers, a sealed live layer, a sealed layer without a root, double spaces, a
        // carriage return, a bad health, a bad time, a bad size, a bad note, a missing field,
        // two squash layers, two parents.
        let layer =
            |tail: &str| std::format!("{}{live}layer 01 frozen unsealed - - {tail}", head());
        for text in [
            std::format!("{}{live}layer 01 live unsealed - - - ok 0 0 -\n", head()),
            std::format!("{}layer 00 live sealed - - - ok 0 0 -\n", head()),
            std::format!("{}{live}layer 01 frozen sealed - - - ok 0 0 -\n", head()),
            std::format!("{}layer 00  live unsealed - - - ok 0 0 -\n", head()),
            "STAFLAYR 2\r\nnext 01\nino 1\nlower -\nlayer 00 live unsealed - - - ok 0 0 -\n".into(),
            std::format!("{}{live}", head()).replace(" ok ", " fine "),
            layer("00 ok -1 0 -\n"),
            layer("00 ok 01 0 -\n"),
            layer("00 ok 0 1x -\n"),
            layer("00 ok 0 0 6D\n"),
            layer("00 ok 0 0 6\n"),
            layer("00 ok 0 0 zz\n"),
            layer("00 ok 0 0\n"),
            layer("00 ok 0 0 - -\n"),
            layer("00 ok 0 0 -\n").replace("00 ok", "0 ok"),
            std::format!(
                "{}{live}layer 01 squash unsealed - - 00 ok 0 0 -\nlayer 02 squash unsealed - - 00 ok 0 0 -\n",
                head()
            ),
            std::format!("{}{live}layer 01 live unsealed - - 00 ok 0 0 -\n", head()),
        ] {
            assert!(Composition::parse(text.as_bytes()).is_err(), "{text:?}");
        }
        assert!(Composition::parse(full_text().as_bytes()).is_ok());
        // A note of 64 bytes is too long, one of 63 fits.
        let long = "ab".repeat(NOTE_MAX + 1);
        assert!(Composition::parse(layer(&std::format!("00 ok 0 0 {long}\n")).as_bytes()).is_err());
        let fits = "ab".repeat(NOTE_MAX);
        assert!(Composition::parse(layer(&std::format!("00 ok 0 0 {fits}\n")).as_bytes()).is_ok());
    }

    #[test]
    fn seventeen_lines_fit_with_one_squash_and_a_seventeenth_held_layer_is_too_many() {
        let mut text = std::string::String::from("STAFLAYR 2\nnext 20\nino 1\nlower -\n");
        text.push_str("layer 00 deferred unsealed - - - ok 0 0 -\n");
        for n in 1..15 {
            text.push_str(&std::format!(
                "layer {n:02} deferred unsealed - - {:02} ok 0 0 -\n",
                n - 1
            ));
        }
        text.push_str("layer 15 live unsealed - - 14 ok 0 0 -\n");
        let c = Composition::parse(text.as_bytes()).unwrap();
        assert_eq!(c.layers().len(), 16);
        assert_eq!(c.held(), 16);
        // The target of a SQUASH is the seventeenth line.
        let mut squash = text.clone();
        squash.push_str("layer 16 squash unsealed - - 15 ok 0 0 -\n");
        let c = Composition::parse(squash.as_bytes()).unwrap();
        assert_eq!((c.layers().len(), c.held()), (17, 16));
        assert_eq!(render(&c), squash.as_bytes());
        // A seventeenth layer that is no squash target, and an eighteenth line.
        let mut seventeen = text.clone();
        seventeen.push_str("layer 16 frozen unsealed - - 15 ok 0 0 -\n");
        assert_eq!(
            Composition::parse(seventeen.as_bytes()),
            Err(Error::TooMany)
        );
        let mut eighteen = squash.clone();
        eighteen.push_str("layer 17 removing unsealed - - 15 ok 0 0 -\n");
        assert_eq!(Composition::parse(eighteen.as_bytes()), Err(Error::TooMany));
        // The longest text of 17 lines with digests and notes fits MAX_TEXT.
        let d = "ab".repeat(32);
        let note = "cd".repeat(NOTE_MAX);
        let mut full = std::string::String::from("STAFLAYR 2\nnext 20\nino 1\nlower -\n");
        for n in 0..17 {
            let state = if n == 16 {
                "squash"
            } else if n == 15 {
                "live"
            } else {
                "removing"
            };
            let (seal, r, ch) = if state == "live" {
                ("unsealed", "-", "-")
            } else {
                ("sealed", d.as_str(), d.as_str())
            };
            let parent = if n == 0 {
                "-".to_owned()
            } else {
                std::format!("{:02}", n - 1)
            };
            full.push_str(&std::format!(
                "layer {n:02} {state} {seal} {r} {ch} {parent} damaged 9999999999999999999 9999999999999999999 {note}\n"
            ));
        }
        assert!(full.len() < MAX_TEXT, "{}", full.len());
        let c = Composition::parse(full.as_bytes()).unwrap();
        assert_eq!(render(&c), full.as_bytes());
    }

    #[test]
    fn a_freeze_makes_the_live_layer_frozen_and_a_new_one_stand_on_it() {
        let c = Composition::first();
        let note = Note::new(b"first").unwrap();
        let f = c.frozen(1_790_000_000, note).unwrap();
        assert_eq!(f.next, 2);
        let l = f.layers();
        assert_eq!(l.len(), 2);
        assert_eq!(
            (l[0].state, l[0].time, l[0].note),
            (State::Frozen, 1_790_000_000, note)
        );
        assert_eq!(
            (l[1].number, l[1].state, l[1].parent),
            (1, State::Live, Some(0))
        );
        assert_eq!(f.live().number, 1);
        assert_eq!(Composition::parse(&render(&f)), Ok(f));
        // The volume holds MAX_LAYERS layers at most.
        let mut c = Composition::first();
        for _ in 1..MAX_LAYERS {
            c = c.frozen(0, Note::NONE).unwrap();
        }
        assert_eq!(c.held(), MAX_LAYERS);
        assert!(c.frozen(0, Note::NONE).is_none());
    }
}
