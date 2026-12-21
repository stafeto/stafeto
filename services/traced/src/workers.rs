// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use proto_process::{TRACE_SLOT, TRACE_SLOTS, TRACE_WINDOW, VERSION};
use proto_wire::{Header, Reader, Writer};
use trace::snapshot::{Page, Sample};

const _: () = assert!(
    TRACE_WINDOW.is_multiple_of(4096)
        && TRACE_WINDOW >= trace::snapshot::NET + 4096
        && TRACE_WINDOW >= trace::live::AT + 4096
);

#[derive(Clone, Copy, PartialEq)]
struct Slot {
    serial: u32,
    generation: u64,
    index: usize,
    retired: bool,
}

fn call(method: u16, index: usize, release: u64) -> Option<Slot> {
    let mut w = Writer::new();
    Header::new(method, VERSION).write(&mut w).ok()?;
    if method == TRACE_SLOT {
        w.u32(index as u32).ok()?;
        w.u64(release).ok()?;
    }
    let client = posix_abi::process::try_client()?;
    let reply = rt::sys::send(client.session(), w.as_bytes()).ok()?;
    if !reply.handles.is_empty() {
        return None;
    }
    let mut bytes = [0; rt::abi::MESSAGE_MAX];
    let mut r = Reader::new(reply.bytes(&mut bytes));
    if r.u32().ok()? != 0 {
        return None;
    }
    let serial = r.u32().ok()?;
    let generation = r.u64().ok()?;
    let slot = r.u32().ok()? as usize;
    let retired = match r.u32().ok()? {
        0 => false,
        1 => true,
        _ => return None,
    };
    r.finish().ok()?;
    if slot >= TRACE_SLOTS
        || (method == TRACE_SLOT && slot != index)
        || (serial == 0) != (generation == 0)
    {
        return None;
    }
    Some(Slot {
        serial,
        generation,
        index: slot,
        retired,
    })
}

fn copy(slot: Slot, group: usize) -> Option<Sample> {
    if slot.serial == 0 {
        return None;
    }
    // SAFETY: only the single reader calls TRACE_SLOT. The process service
    // retains this mapping until our next acknowledgement, even across exit.
    let page = unsafe { &*((TRACE_WINDOW + slot.index * 4096) as *const Page) };
    let mut sample = page.read(group)?;
    sample.serial = slot.serial;
    sample.generation = slot.generation;
    Some(sample)
}

#[derive(Default)]
pub struct Workers {
    next: usize,
    release: [u64; TRACE_SLOTS],
    skipped: u64,
}

impl Workers {
    pub fn visit(&mut self, mut emit: impl FnMut(usize, usize, Sample)) {
        let index = self.next;
        self.next = (index + 1) % TRACE_SLOTS;
        let Some(slot) = call(TRACE_SLOT, index, self.release[index]) else {
            self.skipped = self.skipped.saturating_add(1);
            return;
        };
        self.release[index] = 0;
        if slot.serial == 0 {
            return;
        }
        for group in 0..3 {
            if let Some(sample) = copy(slot, group) {
                emit(index, group, sample);
            } else {
                self.skipped = self.skipped.saturating_add(1);
            }
        }
        if slot.retired {
            self.release[index] = slot.generation;
        }
    }
}

#[cfg(feature = "worker-probe")]
pub fn probe() -> Option<()> {
    use rt::{
        abi::{Access, Error},
        sys,
    };
    let own = posix_abi::allocation::process();
    let blocker = sys::mem_create(4096).ok()?;
    sys::mem_map(own, &blocker, 0, 4096, TRACE_WINDOW, Access::Read).ok()?;
    if call(TRACE_SLOT, 0, 0).is_some() {
        return None;
    }
    // SAFETY: only this temporary mapping occupies the slot.
    unsafe { sys::mem_unmap(own, TRACE_WINDOW, 4096) }.ok()?;
    let before = sys::process_handles(own).ok()?.live;
    let slot = call(TRACE_SLOT, 0, 0)?;
    if copy(slot, 0)?.values[0] != 42 || sys::process_handles(own).ok()?.live != before {
        return None;
    }
    // SAFETY: the check requests additional access to the retained mapping.
    if unsafe { sys::mem_protect(own, TRACE_WINDOW, 4096, Access::ReadWrite) }
        != Err(Error::AccessDenied)
    {
        return None;
    }
    rt::println!("traced: worker page mapped");
    let mut last = slot;
    for _ in 0..200 {
        if copy(slot, 0)?.values[0] != 42 {
            return None;
        }
        last = call(TRACE_SLOT, 0, 0)?;
        if last.retired {
            break;
        }
        crate::sys::pause_ms(20);
    }
    if !last.retired || last.generation != slot.generation || copy(last, 0)?.values[0] != 42 {
        return None;
    }
    if call(TRACE_SLOT, 0, last.generation)?.serial != 0 {
        return None;
    }
    rt::println!("traced: worker page retained and released");
    Some(())
}
