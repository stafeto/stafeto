// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `Method::Debug`: a debug session on a program for the caller. The rules
//! are [`posix_process_service::debug`]; the check and debug_attach run in
//! one request of the loop, so no record changes between them.

use super::*;
use posix_process_service::debug::{self, Refusal as Denied};

impl Processes {
    /// Body: the PID. Handles: the channel of the session's notices (NOTIFY)
    /// and the memory object of the copies of pages (MAP_EXEC), both closed
    /// here whatever the answer is. The reply: status u32, the program's name
    /// (NAME_LEN bytes) and the handle of the session, of which the service
    /// keeps no copy.
    pub(super) fn debug(&mut self, caller: usize, r: &mut Request<'_>) -> Answer {
        let mut body = r.body();
        let (Ok(pid), Ok(())) = (body.u32(), body.finish()) else {
            return Answer::Status(Status::BadSize);
        };
        if r.handles.len() != 2 {
            return Answer::Status(Status::BadSize);
        }
        let channel = r.handles.take::<Channel>(0);
        let copy = r.handles.take::<Memory>(1);
        let (Ok(channel), Ok(copy)) = (channel, copy) else {
            return Answer::Status(Status::BadSize);
        };
        let busy = |i| self.loaders.of(i).is_some() || self.replacing[i].is_some();
        let found = debug::target(&self.records, caller, pid, busy)
            .and_then(|target| Ok((target, self.debug.slot(&self.records, caller)?)));
        let (target, slot) = match found {
            Ok(found) => found,
            Err(Denied::Permission) => return refuse(proto_process::PERMISSION),
            Err(Denied::NoProcess) => return refuse(proto_process::NO_PROCESS),
            Err(Denied::Again) => return refuse(proto_process::AGAIN),
            Err(Denied::Full) => return Answer::Status(Status::Kernel(abi::Error::LimitReached)),
        };
        // The notices come at the caller's level.
        let level = self.records.get(caller).expect("the caller").ceiling;
        let record = self.records.get(target).expect("the target");
        let session = match sys::debug_attach_with_copy(&record.process, &channel, level, &copy) {
            Ok(session) => session,
            Err(e) => return Answer::Status(Status::Kernel(e)),
        };
        if r.reply()
            .u32(0)
            .and_then(|()| r.reply().bytes(&record.name))
            .is_err()
        {
            return Answer::Status(Status::BadSize);
        }
        self.debug.take(&self.records, caller, slot);
        Answer::Reply([session.erase()].into())
    }
}
