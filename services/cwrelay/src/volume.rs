// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! STATS of the data file service (#1274), on a session straight from init: the request thread
//! of the service answers it with no job, so a busy or stuck disk holds up nothing. The session
//! binds no identity and opens no file.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering::AcqRel, Ordering::Acquire};
use rt::abi::Error;
use rt::handle::{Channel, Handle};

/// The session, 0 for none.
static SESSION: AtomicU64 = AtomicU64::new(0);
/// init refused the name: the table has no data file service for this program.
static ABSENT: AtomicBool = AtomicBool::new(false);

/// `Ok(None)` for a system with no data file service for the program, `Err` when it did not
/// answer: the session is let go and the next call asks init for a new one.
pub fn stats() -> Result<Option<proto_data::Stats>, ()> {
    if ABSENT.load(Acquire) {
        return Ok(None);
    }
    let mut raw = SESSION.load(Acquire);
    if raw == 0 {
        let parent = posix_abi::random::parent().ok_or(())?;
        // init answers once the service has registered; a service that ended for good is
        // PEER_CLOSED.
        match rt::service::connect(&Handle::<Channel>::borrowed(parent), "datafs") {
            Ok(session) => {
                raw = session.into_raw().0;
                SESSION.store(raw, core::sync::atomic::Ordering::Release);
            }
            Err(proto_wire::Status::Kernel(Error::AccessDenied)) => {
                ABSENT.store(true, core::sync::atomic::Ordering::Release);
                return Ok(None);
            }
            Err(_) => return Err(()),
        }
    }
    let answer = ask(&Handle::borrowed(rt::abi::Handle(raw)));
    if answer.is_err() && SESSION.swap(0, AcqRel) != 0 {
        // SAFETY: the value came from `into_raw` above and has just left the only place
        // that held it.
        drop(Handle::<Channel>::from_raw(rt::abi::Handle(raw)));
    }
    answer.map(Some)
}

fn ask(service: &Handle<Channel>) -> Result<proto_data::Stats, ()> {
    let mut request = proto_wire::Writer::new();
    proto_data::stats(&mut request).map_err(|_| ())?;
    let reply = loop {
        match rt::sys::send(service, request.as_bytes()) {
            Err(Error::Interrupted) => continue,
            other => break other.map_err(|_| ())?,
        }
    };
    let mut buffer = [0; rt::abi::MESSAGE_MAX];
    proto_data::Stats::read(reply.bytes(&mut buffer)).map_err(|_| ())
}
