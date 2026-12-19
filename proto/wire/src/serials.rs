// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The tables of process serials that init and the process service serve to the program that
//! names the spans of the kernel's time stamps (SERIALS, #952): the serial the kernel gave a
//! process (object_info PROCESS_SERIAL), and the name of its record. The request is the header of
//! the method and `first` u32, the place to start at. The reply that is no refusal: status 0 u32,
//! the place to ask next u32 (`END` for no more), the entries in the reply u32, then the entries:
//! the serial u32, with `pid` the PID u32 (the process service's triples; init's pairs have none)
//! and the name of 16 bytes.

use crate::{HEADER_LEN, Header, NAME_LEN, Reader, Status, Writer};

/// The place of a reply that has no more entries after it.
pub const END: u32 = u32::MAX;
/// The bytes of a request.
pub const REQUEST_LEN: usize = HEADER_LEN + 4;
/// The bytes of an entry: a pair, and a triple with the PID.
pub const PAIR_LEN: usize = 4 + NAME_LEN;
pub const TRIPLE_LEN: usize = 8 + NAME_LEN;
/// The most entries of a reply, so that a reply of triples fits a message.
pub const PAGE: usize = 20;

/// One process: its serial, its PID (0 in a pair) and its name, zeros after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub serial: u32,
    pub pid: u32,
    pub name: [u8; NAME_LEN],
}

impl Entry {
    /// An entry named `name`, cut to 15 bytes.
    pub fn new(serial: u32, pid: u32, name: &[u8]) -> Entry {
        let mut field = [0; NAME_LEN];
        let n = name.len().min(NAME_LEN - 1);
        field[..n].copy_from_slice(&name[..n]);
        Entry {
            serial,
            pid,
            name: field,
        }
    }

    /// The name without its zeros.
    pub fn name(&self) -> &[u8] {
        let len = self.name.iter().position(|&b| b == 0).unwrap_or(NAME_LEN);
        &self.name[..len]
    }
}

/// The request of `method` at `version` for the entries from `first`.
pub fn request(method: u16, version: u16, first: u32) -> [u8; REQUEST_LEN] {
    let mut bytes = [0; REQUEST_LEN];
    bytes[..HEADER_LEN].copy_from_slice(&Header::new(method, version).bytes());
    bytes[HEADER_LEN..].copy_from_slice(&first.to_le_bytes());
    bytes
}

/// The place a request asks from: BAD_SIZE unless the body is `first` alone.
pub fn read_request(mut body: Reader<'_>) -> Result<u32, Status> {
    let first = body.u32()?;
    body.finish()?;
    Ok(first)
}

/// The reply: `next` and the entries (at most `PAGE`), as triples when `triples` is set.
pub fn write_reply(
    w: &mut Writer,
    next: u32,
    entries: &[Entry],
    triples: bool,
) -> Result<(), Status> {
    if entries.len() > PAGE {
        return Err(Status::BadSize);
    }
    w.u32(Status::Ok.code())?;
    w.u32(next)?;
    w.u32(entries.len() as u32)?;
    for e in entries {
        w.u32(e.serial)?;
        if triples {
            w.u32(e.pid)?;
        }
        w.bytes(&e.name)?;
    }
    Ok(())
}

/// The reply in `bytes`: the place to ask next and the entries, BAD_SIZE unless it is whole.
pub fn read_reply(bytes: &[u8], triples: bool) -> Result<(u32, [Option<Entry>; PAGE]), Status> {
    let mut r = Reader::new(bytes);
    if r.u32()? != 0 {
        return Err(Status::BadSize);
    }
    let next = r.u32()?;
    let count = r.u32()? as usize;
    if count > PAGE {
        return Err(Status::BadSize);
    }
    let mut out = [None; PAGE];
    for slot in out.iter_mut().take(count) {
        let serial = r.u32()?;
        let pid = if triples { r.u32()? } else { 0 };
        let mut name = [0; NAME_LEN];
        name.copy_from_slice(r.bytes(NAME_LEN)?);
        *slot = Some(Entry { serial, pid, name });
    }
    r.finish()?;
    Ok((next, out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reply_reads_back_as_pairs_and_as_triples() {
        let entries = [
            Entry::new(3, 0, b"netd"),
            Entry::new(9, 7, b"a-very-long-name-here"),
        ];
        for triples in [false, true] {
            let mut w = Writer::new();
            write_reply(&mut w, 5, &entries, triples).unwrap();
            let len = 12 + entries.len() * if triples { TRIPLE_LEN } else { PAIR_LEN };
            assert_eq!(w.as_bytes().len(), len);
            let (next, got) = read_reply(w.as_bytes(), triples).unwrap();
            assert_eq!(next, 5);
            assert_eq!(got[0].unwrap().name(), b"netd");
            assert_eq!(got[1].unwrap().name(), b"a-very-long-nam");
            assert_eq!(got[1].unwrap().pid, if triples { 7 } else { 0 });
            assert!(got[2].is_none());
            // A cut reply, and one with a byte too many.
            assert!(read_reply(&w.as_bytes()[..len - 1], triples).is_err());
            let mut long = w.as_bytes().to_vec();
            long.push(0);
            assert!(read_reply(&long, triples).is_err());
        }
    }

    #[test]
    fn a_full_page_of_triples_fits_a_message() {
        let entries = [Entry::new(1, 1, b"x"); PAGE];
        let mut w = Writer::new();
        write_reply(&mut w, END, &entries, true).unwrap();
        assert!(w.as_bytes().len() <= abi::MESSAGE_MAX);
        assert!(write_reply(&mut Writer::new(), END, &[entries[0]; PAGE + 1], true).is_err());
    }

    #[test]
    fn the_request_is_the_header_and_the_place() {
        let bytes = request(15, 2, 9);
        assert_eq!(read_request(Reader::new(&bytes[HEADER_LEN..])), Ok(9));
        assert!(read_request(Reader::new(&bytes[HEADER_LEN..HEADER_LEN + 3])).is_err());
    }
}
