// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The descriptions of the RAM file service in SCM_RIGHTS: a file, a directory or a random device
//! goes as a pass of that service (EXPORT, `proto_fs::Method::Export`), which holds one reference
//! of the description, and the receiver's session adopts it (ADOPT, `Method::Adopt`): the
//! description becomes a number of that session, with its offset and open mode as the sender had
//! them, and a descriptor of the receiver's table. The model is `data::export` and `data::adopt`.

use crate::constants::*;
use core::ffi::c_int;
use rt::handle::{Channel, Handle};

/// Too many descriptions in flight (the errno of Linux).
const ETOOMANYREFS: i32 = 109;

/// EXPORT of the description of the RAM descriptor `fd` (its number in the session with the service):
/// the pass, to send in the message. The service holds a reference for it until it is adopted.
pub fn export(fd: u32) -> Result<Handle<Channel>, i32> {
    let transport = crate::shared::with_descriptors(&[], |files| Ok(files.transport()))?;
    transport.files().export(fd).map_err(|status| {
        // The service or the tree has its most passes: the refusal of a message with too many
        // descriptions in flight.
        if matches!(status, proto_wire::Status::Unknown(code) if code == proto_fs::TOO_MANY_OPEN_FILES)
        {
            ETOOMANYREFS
        } else {
            crate::error(posix_fs::FsError::from(status))
        }
    })
}

/// ADOPT of a pass of the RAM file service received in a message: a descriptor of this process
/// (the lowest free one) for the description. The pass is spent, or closes with the error.
pub fn adopt(pass: Handle<Channel>, cloexec: bool, clofork: bool) -> Result<c_int, i32> {
    let transport = crate::shared::with_descriptors(&[], |files| Ok(files.transport()))?;
    let captured = match transport.files().adopt(pass) {
        Ok(captured) => captured,
        Err((status, back)) => {
            // The pass comes back unspent when the service refuses: closing it gives its
            // reference up.
            drop(back);
            return Err(crate::error(posix_fs::FsError::from(status)));
        }
    };
    let target = transport
        .capture_opened_target(captured.held, captured.flags & 3)
        .map_err(crate::error)?;
    let flags = crate::descriptor_flags(
        if cloexec { O_CLOEXEC } else { 0 } | if clofork { O_CLOFORK } else { 0 },
    );
    let inserted = crate::shared::growing(|files| {
        files
            .insert(target, flags)
            .map_err(crate::shared::page_error)
    });
    match inserted {
        Ok(fd) => Ok(fd as c_int),
        Err(errno) => {
            // No place for it in the table: the description goes with the failed receipt.
            let _ = transport.release(Some(target));
            Err(errno)
        }
    }
}
