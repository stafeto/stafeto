// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The public key of the user in the command line (stafeto-design
//! tasks/2026-12-22-pi5-ethernet-design.md, 14.3). The owner of an image
//! writes `stafeto.ssh_key=ssh-ed25519 AAAA...` into the command line file of
//! the boot partition, and the firmware puts the line into `/chosen/bootargs`
//! of the device tree. init reads it from its copy of the tree
//! (abi::INIT_DEVICE_TREE) and appends the key, and nothing else of the line,
//! to the arguments of the record that asks for it (`table::Record::ssh_key`).
//! The reader takes any bytes.

use kboot::fdt::{Event, Fdt};

/// The start of the word that carries the key.
const WORD: &[u8] = b"stafeto.ssh_key=";
/// The one kind of key taken: an RSA key does not fit the arguments.
const KIND: &[u8] = b"ssh-ed25519";
/// The characters of an ed25519 public key in base64.
const BLOB_LEN: usize = 68;
/// The bytes of the line `ssh-ed25519 <base64>`.
pub const LINE_LEN: usize = KIND.len() + 1 + BLOB_LEN;

/// What the command line holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    /// One well formed key, as the line `ssh-ed25519 <base64>`.
    Accepted([u8; LINE_LEN]),
    /// No word with the key.
    Absent,
    /// Two words with a key, another kind of key, or a damaged one.
    Invalid,
}

/// The key of `/chosen/bootargs` of the tree in `tree`; Absent for a tree
/// that does not parse or has no command line.
pub fn read(tree: &[u8]) -> Key {
    let Ok(fdt) = Fdt::new(tree) else {
        return Key::Absent;
    };
    let mut depth = 0;
    let mut chosen = false;
    let mut line = None;
    let walked = fdt.walk(|event| match event {
        Event::BeginNode { name, depth: at } => {
            depth = at;
            chosen = at == 2 && name == "chosen";
        }
        Event::EndNode => {
            depth -= 1;
            chosen = false;
        }
        Event::Prop { name, value } => {
            if chosen && depth == 2 && name == "bootargs" {
                line = Some(value);
            }
        }
    });
    match (walked, line) {
        (Ok(()), Some(line)) => of_command_line(line),
        _ => Key::Absent,
    }
}

/// The key of a command line, which ends at its first zero byte. The word
/// after the kind is the key; what follows it (the comment of a pasted key,
/// other words of the line) is left alone.
pub fn of_command_line(line: &[u8]) -> Key {
    let line = line.split(|&b| b == 0).next().unwrap_or(&[]);
    let mut words = line
        .split(u8::is_ascii_whitespace)
        .filter(|w| !w.is_empty());
    let mut key = Key::Absent;
    while let Some(word) = words.next() {
        let Some(kind) = word.strip_prefix(WORD) else {
            continue;
        };
        if key != Key::Absent || kind != KIND {
            return Key::Invalid;
        }
        match words.next().and_then(line_of) {
            Some(line) => key = Key::Accepted(line),
            None => return Key::Invalid,
        }
    }
    key
}

/// The line of the key whose base64 is `blob`: 51 bytes that are the name
/// `ssh-ed25519` and 32 bytes of the key, each after its length.
fn line_of(blob: &[u8]) -> Option<[u8; LINE_LEN]> {
    if blob.len() != BLOB_LEN {
        return None;
    }
    let mut bytes = [0u8; BLOB_LEN / 4 * 3];
    for (four, three) in blob.chunks(4).zip(bytes.chunks_mut(3)) {
        let mut word = 0u32;
        for &c in four {
            word = word << 6 | u32::from(digit(c)?);
        }
        three.copy_from_slice(&word.to_be_bytes()[1..]);
    }
    if bytes[..4] != [0, 0, 0, 11] || &bytes[4..15] != KIND || bytes[15..19] != [0, 0, 0, 32] {
        return None;
    }
    let mut line = [b' '; LINE_LEN];
    line[..KIND.len()].copy_from_slice(KIND);
    line[KIND.len() + 1..].copy_from_slice(blob);
    Some(line)
}

fn digit(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kboot::fdt::Builder;

    /// The base64 of the key of 32 bytes 0..32.
    const BLOB: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";
    const LINE: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";

    fn line(text: &str) -> Key {
        of_command_line(text.as_bytes())
    }

    fn accepted() -> Key {
        Key::Accepted(LINE.as_bytes().try_into().unwrap())
    }

    #[test]
    fn a_key_among_the_words_of_the_line() {
        let text = format!(
            "coherent_pool=1M smsc95xx.macaddr=02:00:00:00:00:01  stafeto.panic=reset\tstafeto.ssh_key={LINE} me@host vc_mem.mem_base=0x3f000000\0"
        );
        assert_eq!(line(&text), accepted());
        assert_eq!(line(&format!("stafeto.ssh_key={LINE}\n\0")), accepted());
        // Past the zero byte nothing is read.
        assert_eq!(
            line(&format!("stafeto.ssh_key={LINE}\0 stafeto.ssh_key=x")),
            accepted()
        );
    }

    #[test]
    fn a_line_without_the_word_has_no_key() {
        for text in [
            "",
            "\0",
            "stafeto.panic=reset",
            "stafeto.ssh_key",
            "xstafeto.ssh_key=ssh-ed25519",
            "ssh-ed25519",
            &format!("\0stafeto.ssh_key={LINE}"),
        ] {
            assert_eq!(line(text), Key::Absent, "{text:?}");
        }
    }

    #[test]
    fn hostile_and_damaged_keys_are_invalid() {
        let short = &BLOB[..67];
        let long = format!("{BLOB}A");
        let rsa = BLOB.replace("AAAAC3NzaC1lZDI1NTE5", "AAAAB3NzaC1yc2EAAAAD");
        let other_length = BLOB.replace("AAAAIAAB", "AAAAIQAB");
        let not_base64 = BLOB.replacen('A', "-", 1);
        let padded = format!("{}=", &BLOB[..67]);
        for text in [
            "stafeto.ssh_key=".to_owned(),
            "stafeto.ssh_key= ssh-ed25519".to_owned(),
            "stafeto.ssh_key=ssh-ed25519".to_owned(),
            "stafeto.ssh_key=ssh-ed25519 \0".to_owned(),
            format!("stafeto.ssh_key=ssh-rsa {BLOB}"),
            format!("stafeto.ssh_key={BLOB}"),
            format!("stafeto.ssh_key=ssh-ed25519,{BLOB}"),
            format!("stafeto.ssh_key=ssh-ed25519x {BLOB}"),
            format!("stafeto.ssh_key=ssh-ed25519 {short}"),
            format!("stafeto.ssh_key=ssh-ed25519 {long}"),
            format!("stafeto.ssh_key=ssh-ed25519 {rsa}"),
            format!("stafeto.ssh_key=ssh-ed25519 {other_length}"),
            format!("stafeto.ssh_key=ssh-ed25519 {not_base64}"),
            format!("stafeto.ssh_key=ssh-ed25519 {padded}"),
            format!("stafeto.ssh_key=ssh-ed25519 \"{BLOB}\""),
            format!("stafeto.ssh_key=ssh-ed25519 {}", "é".repeat(34)),
            format!("stafeto.ssh_key={LINE} stafeto.ssh_key={LINE}"),
            format!("stafeto.ssh_key={LINE} stafeto.ssh_key="),
            format!("stafeto.ssh_key=junk stafeto.ssh_key={LINE}"),
        ] {
            assert_eq!(line(&text), Key::Invalid, "{text:?}");
        }
    }

    #[test]
    fn every_cut_and_every_changed_byte_of_a_line_is_answered() {
        let whole = format!("stafeto.ssh_key={LINE} c").into_bytes();
        for len in 0..whole.len() {
            let _ = of_command_line(&whole[..len]);
        }
        for at in 0..whole.len() {
            for byte in [0, b' ', b'=', b'A', 0x7f, 0xff] {
                let mut damaged = whole.clone();
                damaged[at] = byte;
                let _ = of_command_line(&damaged);
            }
        }
    }

    #[test]
    fn the_command_line_of_chosen_alone() {
        let text = format!("stafeto.ssh_key={LINE}\0");
        let tree = |node: &str| {
            Builder::new()
                .begin("")
                .begin(node)
                .prop("bootargs", text.as_bytes())
                .end()
                .end()
                .finish()
        };
        assert_eq!(read(&tree("chosen")), accepted());
        assert_eq!(read(&tree("other")), Key::Absent);
        assert_eq!(read(&[0; 4096]), Key::Absent);
        let whole = tree("chosen");
        for len in 0..whole.len() {
            assert_eq!(read(&whole[..len]), Key::Absent);
        }
    }
}
