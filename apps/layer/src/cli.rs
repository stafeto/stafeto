// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The command line: the commands, the words that name a layer and the note of a snapshot.

use crate::{NOTE_MAX, PREFIX_MIN};
use alloc::string::String;

/// The usage, one line each, as the program prints it on the standard error.
pub const USAGE: [&str; 9] = [
    "usage: layer list [-v]",
    "       layer status",
    "       layer freeze [--no-wait] [-m <note>]",
    "       layer rollback <layer>",
    "       layer squash <from> <to>",
    "       layer check [<layer>|all]",
    "       layer remove <layer>",
    "a layer is its number (one or two digits) or its chain id (64 hex digits, or the first 12 or more of them)",
    "a note is at most 63 printable ASCII bytes",
];

/// The first digits of a chain id, or all 64 of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Digest {
    bytes: [u8; 32],
    digits: usize,
}

impl Digest {
    /// The id a text of `PREFIX_MIN` to 64 hex digits gives (any case).
    pub fn parse(text: &str) -> Option<Digest> {
        if !(PREFIX_MIN..=64).contains(&text.len()) {
            return None;
        }
        let mut bytes = [0u8; 32];
        for (i, c) in text.bytes().enumerate() {
            let nibble = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return None,
            };
            bytes[i / 2] |= nibble << (4 * (1 - i % 2));
        }
        Some(Digest {
            bytes,
            digits: text.len(),
        })
    }

    /// The number of digits given.
    pub fn digits(&self) -> usize {
        self.digits
    }

    /// Whether `full` begins with these digits.
    pub fn matches(&self, full: &[u8; 32]) -> bool {
        (0..self.digits).all(|i| nibble(&self.bytes, i) == nibble(full, i))
    }

    /// The digits as given, in lower case.
    pub fn text(&self) -> String {
        (0..self.digits)
            .map(|i| char::from_digit(u32::from(nibble(&self.bytes, i)), 16).unwrap_or('0'))
            .collect()
    }

    /// The whole id, when all 64 digits were given.
    pub fn whole(&self) -> Option<[u8; 32]> {
        (self.digits == 64).then_some(self.bytes)
    }
}

fn nibble(bytes: &[u8; 32], at: usize) -> u8 {
    (bytes[at / 2] >> (4 * (1 - at % 2))) & 15
}

/// A word that names a layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Which {
    Number(u8),
    Chain(Digest),
}

impl Which {
    /// One or two decimal digits are a number, 12 to 64 hex digits a chain id.
    pub fn parse(text: &str) -> Option<Which> {
        if (1..=2).contains(&text.len()) && text.bytes().all(|c| c.is_ascii_digit()) {
            return text.parse().ok().map(Which::Number);
        }
        Digest::parse(text).map(Which::Chain)
    }
}

/// What `layer check` is asked to go through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    All,
    One(Which),
}

/// A command with its arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    List {
        verbose: bool,
    },
    Status,
    /// `wait` false for `--no-wait`: the command returns after the commit.
    Freeze {
        note: String,
        wait: bool,
    },
    Rollback(Which),
    Squash(Which, Which),
    Check(Scope),
    Remove(Which),
}

impl Command {
    /// Whether the command changes the layers (or marks one damaged), which only the superuser may do.
    pub fn changes(&self) -> bool {
        !matches!(self, Command::List { .. } | Command::Status)
    }

    /// The word of the command, for the lines of a refusal.
    pub fn verb(&self) -> &'static str {
        match self {
            Command::List { .. } => "list",
            Command::Status => "status",
            Command::Freeze { .. } => "freeze",
            Command::Rollback(_) => "rollback",
            Command::Squash(..) => "squash",
            Command::Check(_) => "check",
            Command::Remove(_) => "remove",
        }
    }
}

/// Whether `note` fits a snapshot: at most `NOTE_MAX` printable ASCII bytes.
pub fn note_fits(note: &str) -> bool {
    note.len() <= NOTE_MAX && note.bytes().all(|c| (0x20..0x7f).contains(&c))
}

/// The command a line of arguments (without the program's name) gives, or None for a line the
/// usage describes better.
pub fn parse<S: AsRef<str>>(args: &[S]) -> Option<Command> {
    let words: alloc::vec::Vec<&str> = args.iter().map(AsRef::as_ref).collect();
    let layer = |text: &str| Which::parse(text);
    match words[..] {
        ["list"] => Some(Command::List { verbose: false }),
        ["list", "-v"] => Some(Command::List { verbose: true }),
        ["status"] => Some(Command::Status),
        ["freeze"] => Some(Command::Freeze {
            note: String::new(),
            wait: true,
        }),
        ["freeze", "--no-wait"] => Some(Command::Freeze {
            note: String::new(),
            wait: false,
        }),
        ["freeze", "-m", note] if note_fits(note) => Some(Command::Freeze {
            note: note.into(),
            wait: true,
        }),
        ["freeze", "--no-wait", "-m", note] | ["freeze", "-m", note, "--no-wait"]
            if note_fits(note) =>
        {
            Some(Command::Freeze {
                note: note.into(),
                wait: false,
            })
        }
        ["rollback", which] => layer(which).map(Command::Rollback),
        ["squash", from, to] => Some(Command::Squash(layer(from)?, layer(to)?)),
        ["check"] | ["check", "all"] => Some(Command::Check(Scope::All)),
        ["check", which] => layer(which).map(|w| Command::Check(Scope::One(w))),
        ["remove", which] => layer(which).map(Command::Remove),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(line: &str) -> Option<Command> {
        let words: alloc::vec::Vec<&str> = line.split_whitespace().collect();
        parse(&words)
    }

    const ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn a_word_is_a_number_or_a_chain_id() {
        assert_eq!(Which::parse("3"), Some(Which::Number(3)));
        assert_eq!(Which::parse("07"), Some(Which::Number(7)));
        assert_eq!(Which::parse("99"), Some(Which::Number(99)));
        // Three digits are neither a number nor a prefix long enough.
        assert_eq!(Which::parse("100"), None);
        assert_eq!(Which::parse(""), None);
        assert_eq!(Which::parse("ab"), None);
        assert_eq!(Which::parse("-1"), None);
        // 11 digits are too few, 12 are a prefix, 64 are the id, 65 are too many.
        assert_eq!(Which::parse(&ID[..11]), None);
        assert_eq!(Which::parse(&ID[..12]).map(digits), Some(12));
        assert_eq!(Which::parse(ID).map(digits), Some(64));
        assert_eq!(Which::parse(&alloc::format!("{ID}0")), None);
        assert_eq!(Which::parse("0123456789ag"), None);
        // Twelve decimal digits are a prefix of a chain id.
        assert_eq!(Which::parse("123456789012").map(digits), Some(12));
    }

    fn digits(w: Which) -> usize {
        match w {
            Which::Chain(d) => d.digits(),
            Which::Number(_) => 0,
        }
    }

    #[test]
    fn a_prefix_matches_the_start_of_the_id_in_any_case() {
        let mut full = [0u8; 32];
        for (i, b) in full.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(3);
        }
        let text: String = full.iter().map(|b| alloc::format!("{b:02x}")).collect();
        let upper = text[..13].to_uppercase();
        for t in [&text[..12], &text[..13], &upper[..]] {
            let d = Digest::parse(t).unwrap();
            assert!(d.matches(&full), "{t}");
            assert_eq!(d.whole(), None);
        }
        assert_eq!(Digest::parse(&text).unwrap().whole(), Some(full));
        assert_eq!(Digest::parse(&upper).unwrap().text(), text[..13]);
        assert_eq!(Digest::parse(&text).unwrap().text(), text);
        // One digit of difference, at the odd place and at the even one.
        let mut other = full;
        other[6] ^= 0x10;
        assert!(!Digest::parse(&text[..13]).unwrap().matches(&other));
        other[6] ^= 0x10;
        other[6] ^= 0x01;
        assert!(Digest::parse(&text[..14]).unwrap().matches(&full));
        assert!(!Digest::parse(&text[..14]).unwrap().matches(&other));
        // Digits past the prefix do not count.
        let mut tail = full;
        tail[20] ^= 0xff;
        assert!(Digest::parse(&text[..13]).unwrap().matches(&tail));
    }

    #[test]
    fn the_commands_parse() {
        assert_eq!(p("list"), Some(Command::List { verbose: false }));
        assert_eq!(p("list -v"), Some(Command::List { verbose: true }));
        assert_eq!(p("status"), Some(Command::Status));
        assert_eq!(
            p("freeze"),
            Some(Command::Freeze {
                note: String::new(),
                wait: true
            })
        );
        assert_eq!(
            p("freeze -m first"),
            Some(Command::Freeze {
                note: "first".into(),
                wait: true
            })
        );
        // `--no-wait` returns after the commit, with the note before or after it.
        assert_eq!(
            p("freeze --no-wait"),
            Some(Command::Freeze {
                note: String::new(),
                wait: false
            })
        );
        assert_eq!(
            p("freeze --no-wait -m first"),
            Some(Command::Freeze {
                note: "first".into(),
                wait: false
            })
        );
        assert_eq!(
            p("freeze -m first --no-wait"),
            p("freeze --no-wait -m first")
        );
        assert_eq!(p("freeze --wait"), None);
        assert_eq!(p("rollback 2"), Some(Command::Rollback(Which::Number(2))));
        assert_eq!(
            p("squash 0 1"),
            Some(Command::Squash(Which::Number(0), Which::Number(1)))
        );
        assert_eq!(p("check"), Some(Command::Check(Scope::All)));
        assert_eq!(p("check all"), Some(Command::Check(Scope::All)));
        assert_eq!(
            p("check 4"),
            Some(Command::Check(Scope::One(Which::Number(4))))
        );
        assert_eq!(p("remove 5"), Some(Command::Remove(Which::Number(5))));
        assert!(matches!(
            p(&alloc::format!("rollback {ID}")),
            Some(Command::Rollback(Which::Chain(_)))
        ));
    }

    #[test]
    fn a_bad_line_is_none() {
        for line in [
            "",
            "frobnicate",
            "list -x",
            "list -v extra",
            "status now",
            "freeze -m",
            "freeze first",
            "freeze -m a b",
            "freeze -n x",
            "rollback",
            "rollback 1 2",
            "rollback abc",
            "squash 1",
            "squash 1 2 3",
            "squash 1 xyz",
            "check 1 2",
            "check 100",
            "remove",
            // The commands of later steps are not in the usage.
            "diff 1",
            "export 1 a.tar",
            "import a.tar",
            "run -- ls",
        ] {
            assert_eq!(p(line), None, "{line:?}");
        }
        // An option's word is not mistaken for a layer.
        assert_eq!(p("check -v"), None);
    }

    #[test]
    fn a_note_is_printable_ascii_of_at_most_63_bytes() {
        let long = "n".repeat(63);
        assert!(note_fits(&long));
        assert!(!note_fits(&"n".repeat(64)));
        assert!(note_fits(""));
        assert!(note_fits("a b~"));
        assert!(!note_fits("tab\there"));
        assert!(!note_fits("new\nline"));
        assert!(!note_fits("del\x7f"));
        assert!(!note_fits("caf\u{e9}"));
        assert_eq!(p(&alloc::format!("freeze -m {}", "n".repeat(64))), None);
        // A note with spaces is one word of the line of the program.
        assert_eq!(
            parse(&["freeze", "-m", "two words"]),
            Some(Command::Freeze {
                note: "two words".into(),
                wait: true
            })
        );
    }

    #[test]
    fn only_the_reading_commands_are_open_to_everyone() {
        for (line, changes) in [
            ("list", false),
            ("list -v", false),
            ("status", false),
            ("freeze", true),
            ("rollback 1", true),
            ("squash 1 2", true),
            ("check", true),
            ("check 1", true),
            ("remove 1", true),
        ] {
            assert_eq!(p(line).unwrap().changes(), changes, "{line}");
        }
    }
}
