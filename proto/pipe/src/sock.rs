// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Sockets of the pipe service. A socket is a description of the
//! service of a third kind, numbered `SOCK_END | slot`; the layer names it
//! like a pipe end (`Target::Pipe`), so read, write, close, dup, fork, exec,
//! fcntl and poll take the paths of the pipes. The calls only a socket has
//! are the methods SOCK_*.
//!
//! - SOCK_CREATE: body domain u32 (UNIX, INET), kind u32 (STREAM, DGRAM),
//!   flags u32 (NONBLOCK alone). Reply: status, the socket u32.
//!   SOCK_PAIR: the same body, UNIX only. Reply: status, two sockets.
//! - SOCK_BIND: body the socket, an address. SOCK_LISTEN: the socket, the
//!   backlog u32. SOCK_CONNECT: the socket, an address. SOCK_SHUTDOWN: the
//!   socket, how u32 (0 read, 1 write, 2 both). SOCK_NAME: the socket,
//!   which u32 (0 own, 1 peer); reply status and the address. SOCK_OPT: the
//!   socket, the option u32, set u32 (0 get, 1 set), the value u32; reply
//!   status and the value.
//!   SOCK_CONNECT to a listener whose queue is full is EAGAIN for a socket
//!   with NONBLOCK, and CONNECT_WAIT for any other: the layer then makes the
//!   connect again as the long operation SOCK_CONNECT_WAIT, SOCK_CONNECT_TAKE
//!   (body k u64 first, then the body of SOCK_CONNECT), which waits until the
//!   listener has room, or the connect is made. READY with nothing.
//! - SOCK_ACCEPT, SOCK_ACCEPT_TAKE (body k u64 first): the listening
//!   socket. A long operation (proto_wire::long); READY with the new socket
//!   u32 and the peer's address.
//! - SOCK_SEND, SOCK_SEND_TAKE: the socket, flags u32, the count of
//!   descriptions u32 and each one u32, an address (NONE for the connected
//!   peer), then the bytes. READY with the count u32 sent.
//! - SOCK_RECV, SOCK_RECV_TAKE: the socket, flags u32, the most bytes u32,
//!   the most descriptions u32. READY with the flags of the message u32
//!   (OUT_TRUNC, OUT_CTRUNC), the count of descriptions u32, the word of their
//!   kinds (`KIND_NONE`, `KIND_NET`, `KIND_DATA`, `KIND_RAM`, 4 bits each) and each
//!   description u32, the sender's address, then the bytes.
//!
//! An address is kind u32 (NONE, INET, UNIX), port u32, the file node u64,
//! the length of the path u32 and the path (at most NAME_MAX bytes).

use proto_wire::{Reader, Status, Writer};

/// A socket's description number: `SOCK_END | slot`.
pub const SOCK_END: u32 = 1 << 30;
/// The sockets of the service.
pub const SOCKETS: usize = 40;
/// The bytes of a socket's receive buffer (SO_RCVBUF, SO_SNDBUF).
pub const RING: usize = 4096;
/// The most bytes one send carries, and so the largest datagram.
pub const SEND_MAX: usize = 800;
/// The most descriptions one message carries.
pub const FDS_MAX: usize = 8;
/// A pass of the network service (a socket of AF_INET sent as SCM_RIGHTS)
/// stands in the list of descriptions of a message as `PASS + k`, k the
/// number of its handle among the handles of the message (`PASSES_PER_MESSAGE`
/// at most). No description of the service has a number that high.
pub const PASS: u32 = 0xFFFF_FFE0;
/// The handles of passes one message carries at most.
pub const PASSES_PER_MESSAGE: usize = 4;

/// What service a pass belongs to, stated for each description of a message in the word `kinds`
/// (4 bits each, the first description in the lowest): `KIND_NONE` for a description of this
/// service (a socket or a pipe: its number is in the list), `KIND_NET` for a socket of the network
/// service and `KIND_DATA` for a description of the data file service (a pass of each, listed as
/// `PASS + k`). The number a pass is listed under says nothing of its kind. A receiver that finds a
/// kind it does not serve closes the pass, and no pass is ever offered to another service than its
/// own.
pub const KIND_NONE: u32 = 0;
pub const KIND_NET: u32 = 1;
pub const KIND_DATA: u32 = 2;
/// A description of the RAM file service (a pass of it, `PASS + k`). Declared in version 5 so the
/// word of kinds needs no second change; the layer does not send one before the service that
/// issues those passes exists.
pub const KIND_RAM: u32 = 3;

/// The kind of description `i` in `kinds`.
pub const fn kind_of(kinds: u32, i: usize) -> u32 {
    kinds >> (4 * i) & 0xF
}

/// `kinds` with the kind of description `i` set to `kind`.
pub const fn with_kind(kinds: u32, i: usize, kind: u32) -> u32 {
    kinds & !(0xF << (4 * i)) | (kind & 0xF) << (4 * i)
}

/// Whether `kinds` states exactly what `fds` list: a pass (`PASS` and above) has a kind of a
/// service that has passes, any other description has none, and the kinds of the places past the
/// list are zero.
pub fn kinds_fit(fds: &[u32], kinds: u32) -> bool {
    if fds.len() > FDS_MAX || (fds.len() < 8 && kinds >> (4 * fds.len()) != 0) {
        return false;
    }
    fds.iter().enumerate().all(|(i, &fd)| {
        let kind = kind_of(kinds, i);
        if fd >= PASS {
            kind == KIND_NET || kind == KIND_DATA || kind == KIND_RAM
        } else {
            kind == KIND_NONE
        }
    })
}
/// The handles of passes the service holds at most: those of messages that
/// wait in a socket, of sends that wait for room, and of messages whose
/// socket went and whose handles are not closed yet.
pub const PASSES_MAX: usize = 32;
/// The places one root (the processes of one program and its children) may
/// hold at once.
pub const PASSES_PER_ROOT: usize = 8;

// `PASS + place` is a number of `u32` for every place, and no description of the
// service has a number that high.
const _: () = assert!(PASS as u64 + PASSES_MAX as u64 - 1 <= u32::MAX as u64);
const _: () = assert!(PASSES_PER_MESSAGE < PASSES_MAX && PASSES_PER_ROOT <= PASSES_MAX);
const _: () = assert!(PASS > (1 << 31));
// A READY reply of SOCK_RECV (the long reply's two words, the flags, the count,
// the numbers, the address and the bytes) always fits a message, so a reply that
// carries handles is never refused for its size after the message left the socket.
const _: () = assert!(8 + 8 + 4 + 4 * FDS_MAX + ADDR_MAX + SEND_MAX <= abi::MESSAGE_MAX);
/// The most bytes of a path in an address (sun_path).
pub const NAME_MAX: usize = 108;
/// The sockets that wait for an accept at one listener at most.
pub const BACKLOG_MAX: usize = 4;

pub const UNIX: u32 = 1;
pub const INET: u32 = 2;
pub const STREAM: u32 = 1;
pub const DGRAM: u32 = 2;

/// Flags of a send or receive (the layer maps MSG_* to them).
pub const PEEK: u32 = 1;
pub const DONTWAIT: u32 = 2;
/// The last byte of a send is out of band; a receive takes that byte.
pub const OOB: u32 = 4;
/// Flags of a received message.
pub const OUT_TRUNC: u32 = 1;
pub const OUT_CTRUNC: u32 = 2;

pub const OPT_REUSEADDR: u32 = 1;
pub const OPT_TYPE: u32 = 2;
pub const OPT_ERROR: u32 = 3;
pub const OPT_RCVBUF: u32 = 4;
pub const OPT_SNDBUF: u32 = 5;
pub const OPT_ACCEPTCONN: u32 = 6;
pub const OPT_DOMAIN: u32 = 7;
pub const OPT_KEEPALIVE: u32 = 8;
pub const OPT_BROADCAST: u32 = 9;
/// Whether the next byte to read is the mark of a pending out-of-band byte.
pub const OPT_ATMARK: u32 = 10;
/// The handles of passes the service holds (read only, any socket).
pub const OPT_PASSES: u32 = 11;
/// The credentials of the peer, as they were when the socket connected, listened or was made by
/// `socketpair` (SO_PEERCRED). Reply: the pid, the uid and the gid, three u32 words. A socket
/// with no snapshot answers pid 0, uid and gid `u32::MAX`.
pub const OPT_PEERCRED: u32 = 12;

/// EADDRINUSE.
pub const IN_USE: u32 = 708;
/// ENOTCONN.
pub const NOT_CONNECTED: u32 = 709;
/// EISCONN.
pub const CONNECTED: u32 = 710;
/// ECONNREFUSED.
pub const REFUSED: u32 = 711;
/// EDESTADDRREQ.
pub const NO_DESTINATION: u32 = 712;
/// EPROTOTYPE.
pub const BAD_TYPE: u32 = 713;
/// EOPNOTSUPP.
pub const NOT_SUPPORTED: u32 = 714;
/// EADDRNOTAVAIL.
pub const NO_ADDRESS: u32 = 715;
/// EMSGSIZE.
pub const TOO_BIG: u32 = 716;
/// ENOBUFS.
pub const NO_BUFFERS: u32 = 717;
/// ENOPROTOOPT.
pub const NO_OPTION: u32 = 718;
/// ENOTSOCK.
pub const NOT_SOCKET: u32 = 719;
/// ENETUNREACH.
pub const UNREACHABLE: u32 = 720;
/// EAFNOSUPPORT.
pub const NO_FAMILY: u32 = 721;
/// ETOOMANYREFS: a send that would make a cycle of descriptions in flight.
pub const TOO_MANY_REFS: u32 = 722;
/// The answer of SOCK_CONNECT to a blocking socket whose listener has no
/// room in its queue: the connect is made again as SOCK_CONNECT_WAIT, which
/// waits for the listener to accept.
pub const CONNECT_WAIT: u32 = 723;

pub const ADDR_NONE: u32 = 0;
pub const ADDR_INET: u32 = 1;
pub const ADDR_UNIX: u32 = 2;

/// An address of a socket: a port of the loopback (INET) or a file node and
/// its path (UNIX).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Addr {
    pub kind: u32,
    pub port: u16,
    pub node: u64,
    pub len: u8,
    pub name: [u8; NAME_MAX],
}

/// The longest address on the wire.
pub const ADDR_MAX: usize = 20 + NAME_MAX;

impl Addr {
    pub const NONE: Addr = Addr {
        kind: ADDR_NONE,
        port: 0,
        node: 0,
        len: 0,
        name: [0; NAME_MAX],
    };

    pub const fn inet(port: u16) -> Addr {
        Addr {
            kind: ADDR_INET,
            port,
            ..Addr::NONE
        }
    }

    pub fn unix(node: u64, path: &[u8]) -> Option<Addr> {
        if path.len() > NAME_MAX {
            return None;
        }
        let mut a = Addr {
            kind: ADDR_UNIX,
            node,
            len: path.len() as u8,
            ..Addr::NONE
        };
        a.name[..path.len()].copy_from_slice(path);
        Some(a)
    }

    pub fn path(&self) -> &[u8] {
        &self.name[..usize::from(self.len)]
    }

    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        w.u32(self.kind)?;
        w.u32(u32::from(self.port))?;
        w.u64(self.node)?;
        w.u32(u32::from(self.len))?;
        w.bytes(self.path())
    }

    pub fn read(r: &mut Reader<'_>) -> Result<Addr, Status> {
        let kind = r.u32()?;
        let port = r.u32()?;
        let node = r.u64()?;
        let len = r.u32()? as usize;
        if kind > ADDR_UNIX || port > 0xffff || len > NAME_MAX {
            return Err(Status::BadSize);
        }
        let mut a = Addr {
            kind,
            port: port as u16,
            node,
            len: len as u8,
            ..Addr::NONE
        };
        a.name[..len].copy_from_slice(r.bytes(len)?);
        Ok(a)
    }
}

/// SOCK_SEND or SOCK_SEND_TAKE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Send<'a> {
    pub key: Option<u64>,
    pub end: u32,
    pub flags: u32,
    pub fds: [u32; FDS_MAX],
    pub nfds: usize,
    /// The kind of each description (`kinds_fit`).
    pub kinds: u32,
    pub to: Addr,
    pub bytes: &'a [u8],
}

impl<'a> Send<'a> {
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        if self.bytes.len() > SEND_MAX
            || self.nfds > FDS_MAX
            || self.key == Some(0)
            || !kinds_fit(&self.fds[..self.nfds], self.kinds)
        {
            return Err(Status::BadSize);
        }
        match self.key {
            None => crate::Method::SockSend.header().write(w)?,
            Some(key) => {
                crate::Method::SockSendTake.header().write(w)?;
                w.u64(key)?;
            }
        }
        w.u32(self.end)?;
        w.u32(self.flags)?;
        w.u32(self.nfds as u32)?;
        w.u32(self.kinds)?;
        for &fd in &self.fds[..self.nfds] {
            w.u32(fd)?;
        }
        self.to.write(w)?;
        w.bytes(self.bytes)
    }

    pub fn parse(mut body: Reader<'a>, take: bool) -> Result<Send<'a>, Status> {
        let key = if take { Some(body.u64()?) } else { None };
        let end = body.u32()?;
        let flags = body.u32()?;
        let nfds = body.u32()? as usize;
        if nfds > FDS_MAX || key == Some(0) || flags & !(PEEK | DONTWAIT | OOB) != 0 {
            return Err(Status::BadSize);
        }
        let kinds = body.u32()?;
        let mut fds = [0; FDS_MAX];
        for fd in &mut fds[..nfds] {
            *fd = body.u32()?;
        }
        if !kinds_fit(&fds[..nfds], kinds) {
            return Err(Status::BadSize);
        }
        let to = Addr::read(&mut body)?;
        let len = body.left();
        if len > SEND_MAX {
            return Err(Status::BadSize);
        }
        let bytes = body.bytes(len)?;
        Ok(Send {
            key,
            end,
            flags,
            fds,
            nfds,
            kinds,
            to,
            bytes,
        })
    }
}

/// SOCK_RECV or SOCK_RECV_TAKE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Recv {
    pub key: Option<u64>,
    pub end: u32,
    pub flags: u32,
    pub count: u32,
    pub max_fds: u32,
}

impl Recv {
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        if self.count as usize > SEND_MAX || self.max_fds as usize > FDS_MAX || self.key == Some(0)
        {
            return Err(Status::BadSize);
        }
        match self.key {
            None => crate::Method::SockRecv.header().write(w)?,
            Some(key) => {
                crate::Method::SockRecvTake.header().write(w)?;
                w.u64(key)?;
            }
        }
        w.u32(self.end)?;
        w.u32(self.flags)?;
        w.u32(self.count)?;
        w.u32(self.max_fds)
    }

    pub fn parse(mut body: Reader<'_>, take: bool) -> Result<Recv, Status> {
        let key = if take { Some(body.u64()?) } else { None };
        let r = Recv {
            key,
            end: body.u32()?,
            flags: body.u32()?,
            count: body.u32()?,
            max_fds: body.u32()?,
        };
        body.finish()?;
        if r.count as usize > SEND_MAX
            || r.max_fds as usize > FDS_MAX
            || key == Some(0)
            || r.flags & !(PEEK | DONTWAIT | OOB) != 0
        {
            return Err(Status::BadSize);
        }
        Ok(r)
    }
}

/// The result of a READY receive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Received<'a> {
    pub flags: u32,
    pub fds: [u32; FDS_MAX],
    pub nfds: usize,
    pub kinds: u32,
    pub from: Addr,
    pub bytes: &'a [u8],
}

impl<'a> Received<'a> {
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        w.u32(self.flags)?;
        w.u32(self.nfds as u32)?;
        w.u32(self.kinds)?;
        for &fd in &self.fds[..self.nfds] {
            w.u32(fd)?;
        }
        self.from.write(w)?;
        w.bytes(self.bytes)
    }

    pub fn parse(bytes: &'a [u8]) -> Result<Received<'a>, Status> {
        let mut r = Reader::new(bytes);
        let flags = r.u32()?;
        let nfds = r.u32()? as usize;
        if nfds > FDS_MAX {
            return Err(Status::BadSize);
        }
        let kinds = r.u32()?;
        let mut fds = [0; FDS_MAX];
        for fd in &mut fds[..nfds] {
            *fd = r.u32()?;
        }
        let from = Addr::read(&mut r)?;
        let left = r.left();
        Ok(Received {
            flags,
            fds,
            nfds,
            kinds,
            from,
            bytes: r.bytes(left)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Endpoint, Method};
    use proto_wire::HEADER_LEN;

    #[test]
    fn endpoints_of_sockets_are_a_kind_of_their_own() {
        let e = Endpoint::socket(39);
        assert!(e.is_sock() && !e.is_named());
        assert_eq!(e.slot(), 39);
        let mut w = Writer::new();
        e.write(&mut w).unwrap();
        assert_eq!(Endpoint::parse(&mut Reader::new(w.as_bytes())), Ok(e));
        let mut w = Writer::new();
        w.u32(SOCK_END | SOCKETS as u32).unwrap();
        assert_eq!(
            Endpoint::parse(&mut Reader::new(w.as_bytes())),
            Err(Status::BadSize)
        );
        let mut w = Writer::new();
        w.u32(SOCK_END | crate::NAMED_END | 1).unwrap();
        w.u64(1).unwrap();
        assert_eq!(
            Endpoint::parse(&mut Reader::new(w.as_bytes())),
            Err(Status::BadSize)
        );
    }

    #[test]
    fn addresses_round_trip() {
        for a in [
            Addr::NONE,
            Addr::inet(49152),
            Addr::unix(77, b"/tmp/x.sock").unwrap(),
            Addr::unix(1, &[b'a'; NAME_MAX]).unwrap(),
        ] {
            let mut w = Writer::new();
            a.write(&mut w).unwrap();
            assert!(w.as_bytes().len() <= ADDR_MAX);
            assert_eq!(Addr::read(&mut Reader::new(w.as_bytes())), Ok(a));
        }
        assert!(Addr::unix(1, &[0; NAME_MAX + 1]).is_none());
    }

    #[test]
    fn sends_and_receives_fit_a_message() {
        let bytes = [3u8; SEND_MAX];
        let send = Send {
            key: Some(9),
            end: SOCK_END | 3,
            flags: DONTWAIT,
            fds: [1, 2, 3, 4, 5, 6, 7, 8],
            nfds: FDS_MAX,
            kinds: 0,
            to: Addr::unix(5, &[b'p'; NAME_MAX]).unwrap(),
            bytes: &bytes,
        };
        let mut w = Writer::new();
        send.write(&mut w).unwrap();
        assert!(w.as_bytes().len() <= abi::MESSAGE_MAX);
        assert_eq!(
            Send::parse(Reader::new(&w.as_bytes()[HEADER_LEN..]), true),
            Ok(send)
        );
        let recv = Recv {
            key: None,
            end: SOCK_END | 1,
            flags: PEEK,
            count: SEND_MAX as u32,
            max_fds: 8,
        };
        let mut w = Writer::new();
        recv.write(&mut w).unwrap();
        assert_eq!(
            Recv::parse(Reader::new(&w.as_bytes()[HEADER_LEN..]), false),
            Ok(recv)
        );
        let got = Received {
            flags: OUT_TRUNC,
            fds: [PASS + 1; FDS_MAX],
            nfds: FDS_MAX,
            kinds: 0x2121_2121,
            from: Addr::unix(5, &[b'p'; NAME_MAX]).unwrap(),
            bytes: &bytes,
        };
        let mut inner = Writer::new();
        got.write(&mut inner).unwrap();
        assert_eq!(Received::parse(inner.as_bytes()), Ok(got));
        let mut w = Writer::new();
        proto_wire::long::Reply::Ready(inner.as_bytes())
            .write(&mut w)
            .unwrap();
        assert!(w.as_bytes().len() <= abi::MESSAGE_MAX);
        assert_eq!(Method::SockSend.number(), 36);
    }

    #[test]
    fn a_pass_has_the_kind_of_its_service_and_nothing_else_has_one() {
        let fds = [SOCK_END | 4, PASS, PASS + 1];
        let kinds = with_kind(with_kind(0, 1, KIND_NET), 2, KIND_DATA);
        assert_eq!(kinds, 0x210);
        assert!(kinds_fit(&fds, kinds));
        assert_eq!(
            (kind_of(kinds, 0), kind_of(kinds, 1), kind_of(kinds, 2)),
            (0, 1, 2)
        );
        // A pass with no kind, a kind of a service that has none, a kind on a description of the
        // service, and a kind past the list are all refused.
        assert!(!kinds_fit(&fds, 0x010));
        assert!(!kinds_fit(&fds, with_kind(kinds, 1, 4)));
        assert!(!kinds_fit(&fds, with_kind(kinds, 0, KIND_NET)));
        assert!(!kinds_fit(&fds, with_kind(kinds, 3, KIND_NET)));
        // KIND_RAM is declared: a pass of it fits.
        assert!(kinds_fit(&[PASS], KIND_RAM));
        assert!(!kinds_fit(&[SOCK_END | 1], KIND_RAM));
        assert!(kinds_fit(&[], 0));
        assert!(!kinds_fit(&[1; FDS_MAX + 1], 0));
    }

    #[test]
    fn a_send_with_a_wrong_kind_word_does_not_parse() {
        let bytes = [1u8; 4];
        let mut send = Send {
            key: None,
            end: SOCK_END | 3,
            flags: 0,
            fds: [PASS, 7, 0, 0, 0, 0, 0, 0],
            nfds: 2,
            kinds: KIND_DATA,
            to: Addr::NONE,
            bytes: &bytes,
        };
        let mut w = Writer::new();
        send.write(&mut w).unwrap();
        assert_eq!(
            Send::parse(Reader::new(&w.as_bytes()[HEADER_LEN..]), false),
            Ok(send)
        );
        // The writer refuses what the service would, and so does the parser of a forged body.
        send.kinds = 0;
        assert_eq!(send.write(&mut Writer::new()), Err(Status::BadSize));
        let mut forged = Writer::new();
        forged.u32(SOCK_END | 3).unwrap();
        forged.u32(0).unwrap();
        forged.u32(1).unwrap();
        forged.u32(0).unwrap();
        forged.u32(PASS).unwrap();
        Addr::NONE.write(&mut forged).unwrap();
        assert_eq!(
            Send::parse(Reader::new(forged.as_bytes()), false),
            Err(Status::BadSize)
        );
    }
}
