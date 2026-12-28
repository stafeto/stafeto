// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The time budgets of the system's services (`Method::SystemBudgets`, #1723), from the page init
//! writes and maps in this service read-only (`proto_init::status::budgets`).

use proto_init::status::budgets::{AT, Budget, CELLS, Page, SIZE};
use proto_process::{LIST_END, SystemBudget};
use proto_wire::{Reader, Status};
use rt::abi::Access;
use rt::handle::{Outgoing, Process};
use rt::service::{Answer, Request};
use rt::{Handle, sys};

// The window stands between those of the service's own pages and the boot image.
const _: () = assert!(AT > crate::calendar::BASE && AT + (SIZE as usize) < crate::IMAGE);
const _: () = assert!(CELLS < LIST_END as usize);

/// The page, when init mapped one in `own`.
pub fn page(own: &Handle<Process>) -> Option<&'static Page> {
    // A change of the protection to what init gave: it fails where nothing is mapped.
    // SAFETY: this service has no reference into the range.
    unsafe { sys::mem_protect(own, AT, SIZE, Access::Read) }.ok()?;
    // SAFETY: init mapped the page at AT for as long as this process lives; every field is an
    // atomic.
    Some(unsafe { &*(AT as *const Page) })
}

/// The answer to a request of `Method::SystemBudgets` with the body `body`.
pub fn answer(page: Option<&Page>, r: &mut Request<'_>, mut body: Reader<'_>) -> Answer {
    let (Ok(cursor), Ok(())) = (body.u32(), body.finish()) else {
        return Answer::Status(Status::BadSize);
    };
    let Some((page, count)) = page.and_then(|p| Some((p, p.count()?))) else {
        return crate::refuse(proto_process::INVALID);
    };
    let at = cursor as usize;
    let row = page.read(at).map(wire);
    let next = if at < count.saturating_sub(1) {
        cursor + 1
    } else {
        LIST_END
    };
    let w = r.reply();
    let written = w
        .u32(0)
        .and_then(|()| w.u32(next))
        .and_then(|()| w.u32(u32::from(row.is_some())))
        .and_then(|()| row.map_or(Ok(()), |row| row.write(w)));
    match written {
        Ok(()) => Answer::Reply(Outgoing::new()),
        Err(e) => Answer::Status(e),
    }
}

fn wire(b: Budget) -> SystemBudget {
    SystemBudget {
        service: b.record,
        budget: b.budget,
        cpu: u32::from(b.cpu),
        c_us: b.c_us,
        t_us: b.t_us,
        low: u32::from(b.low),
        counted: b.counted,
    }
}
