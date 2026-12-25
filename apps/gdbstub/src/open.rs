// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The session on a program: the process service opens it
//! (`Method::Debug`) on the channel of the notices, with the object of the
//! copies, which this program makes and pays for.

use gdbstub::kernel::{COPIES_LEN, Calls};
use proto_process::Method;
use proto_wire::{Reader, Status, Writer};
use rt::abi::{Access, Error, MESSAGE_MAX, Rights};
use rt::handle::{Channel, DebugSession, Handle, Memory};
use rt::sys;

/// Where the object of the copies is mapped.
const COPIES_AT: usize = 0x0d00_0000;

/// An open session and the program's name.
pub struct Opened {
    pub calls: Calls,
    name: [u8; proto_process::NAME_LEN],
}

impl Opened {
    pub fn name(&self) -> &[u8] {
        let len = self.name.iter().position(|&b| b == 0);
        &self.name[..len.unwrap_or(self.name.len())]
    }
}

/// The object of the copies, mapped here, and the handle of it to send.
fn copies() -> Result<Handle<Memory>, Error> {
    let object = sys::mem_create(COPIES_LEN)?;
    sys::mem_map(
        posix_abi::allocation::process(),
        &object,
        0,
        COPIES_LEN,
        COPIES_AT,
        Access::ReadWrite,
    )?;
    Ok(object)
}

fn refusal(status: u32) -> &'static str {
    match status {
        proto_process::PERMISSION => {
            "not permitted: debugging is the superuser's, and the program must not be on \
             gdbstub's own line of parents, in its process group (a script's `prog & doas \
             gdbstub $!` shares one), or one init started"
        }
        proto_process::NO_PROCESS => "no such process",
        proto_process::AGAIN => "the program is taking a new image: try again",
        proto_process::INVALID => "this system opens no debug session",
        _ => match Status::from_code(status) {
            Status::Kernel(Error::LimitReached) => "too many debug sessions",
            Status::Kernel(Error::BadState) => "the program has a debugger already",
            _ => "the process service refused the session",
        },
    }
}

/// Opens the debug session on the program `pid`, whose notices come to
/// `channel`.
pub fn open(pid: u32, channel: &Handle<Channel>) -> Result<Opened, &'static str> {
    const NO: &str = "no memory for the session";
    let copies = copies().map_err(|_| NO)?;
    let notices =
        sys::handle_duplicate(channel, Rights::NOTIFY | Rights::TRANSFER).map_err(|_| NO)?;
    let mut w = Writer::new();
    Method::Debug
        .header()
        .write(&mut w)
        .and_then(|()| w.u32(pid))
        .map_err(|_| NO)?;
    let session = posix_abi::process::client().session();
    let mut reply = sys::send_handles(session, w.as_bytes(), [notices.erase(), copies.erase()])
        .map_err(|_| "the process service does not answer")?;
    let mut buffer = [0; MESSAGE_MAX];
    let mut body = Reader::new(reply.bytes(&mut buffer));
    let status = body.u32().map_err(|_| NO)?;
    if status != 0 {
        return Err(refusal(status));
    }
    let name = body
        .bytes(proto_process::NAME_LEN)
        .ok()
        .and_then(|n| n.try_into().ok())
        .ok_or("a short answer")?;
    let session = reply
        .handles
        .take::<DebugSession>(0)
        .map_err(|_| "no session in the answer")?;
    // SAFETY: the object of the copies is mapped at this address for the
    // program's life.
    let calls = unsafe { Calls::new(session, COPIES_AT as *mut u8) };
    Ok(Opened { calls, name })
}
