// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Copies of data files. A cold read covering the file supplies the fill;
//! short reads can reuse it. A changed stamp discards a staged copy before
//! it reaches the caller, even when the new file is shorter.

use super::{FILLS, Guard, HITS, SHARED, active, make_piece, verdict};
use crate::{allocation, data, datawin};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use posix_map::cache::{Data, FILE_MAX, MOUNTS, Plan, finish_fill, same_session, valid_fill};
use proto_data::{self as p, generations::Page};
use proto_wire::Writer;
use rt::abi::{self, MESSAGE_MAX};
use rt::handle::{Channel, Handle, Memory};
use rt::sys;

// Accessed under the heap lock, reset by the only thread of the child.
// A parked session handle stays allocated, so its raw number cannot recur.
static PAGES: [(AtomicU64, AtomicUsize); MOUNTS] =
    [const { (AtomicU64::new(0), AtomicUsize::new(0)) }; MOUNTS];

pub(super) fn reset() {
    for (session, _) in &PAGES {
        session.store(0, Ordering::Relaxed);
    }
}

/// At the irreversible handoff all other threads are stopped. The old
/// image will never resume a pinned read. Its arena dies with the image.
pub(crate) fn release_for_exec() {
    if PAGES
        .iter()
        .any(|(key, _)| key.load(Ordering::Relaxed) != 0)
    {
        allocation::heap(|heap| {
            if !cfg!(feature = "break-posix-cache-exec") {
                for (key, _) in &PAGES {
                    if key.swap(0, Ordering::Relaxed) != 0 {
                        let _ = heap.unmap_special(posix_map::Kind::DataGenerations);
                    }
                }
            }
            #[cfg(feature = "trace")]
            if heap.has_generation_page() {
                rt::println!("posix-data: generation page retained at exec");
            } else {
                rt::println!("posix-data: generation pages released at exec");
            }
        });
    }
}

fn snapshot(session: abi::Handle, handle: u32) -> Option<(Data, u32)> {
    let mut w = Writer::new();
    p::handle_call(p::Method::Generation, handle, &mut w).ok()?;
    let mut reply = sys::send(&Handle::<Channel>::borrowed(session), w.as_bytes()).ok()?;
    let mut buffer = [0; MESSAGE_MAX];
    let mut r = p::reply(reply.bytes(&mut buffer)).ok()?;
    let node = r.u32().ok()?;
    let stamp = r.u64().ok()?;
    let len = r.u64().ok()?;
    r.finish().ok()?;
    if len == 0 || len > FILE_MAX as u64 || !same_session(session.0, data::session().map(|s| s.0)) {
        return None;
    }
    let memory = reply.handles.take::<Memory>(0).ok()?;
    let page = allocation::heap(|heap| {
        for (key, base) in &PAGES {
            if key.load(Ordering::Relaxed) == session.0 {
                return Some(base.load(Ordering::Relaxed));
            }
        }
        let (key, base) = PAGES.iter().find(|(k, _)| k.load(Ordering::Relaxed) == 0)?;
        let address = heap
            .map_special_more(memory, 1, posix_map::Kind::DataGenerations)
            .ok()?;
        base.store(address, Ordering::Relaxed);
        key.store(session.0, Ordering::Relaxed);
        Some(address)
    })?;
    Some((
        Data {
            session: session.0.try_into().ok()?,
            handle,
            node,
            stamp,
            page,
        },
        len as u32,
    ))
}

fn page(data: Data) -> &'static Page {
    // SAFETY: the read-only piece remains mapped for this image's lifetime.
    // The child drops all keys and mappings together.
    unsafe { &*(data.page as *const Page) }
}

fn current(data: Data) -> bool {
    page(data).stamp(data.node as usize) == Some(data.stamp)
}

pub(crate) fn pread(handle: u32, offset: u64, out: &mut [u8]) -> Option<Result<usize, i32>> {
    read(handle, offset, out, None)
}

#[cfg(feature = "fast-sendfile")]
pub(super) fn pin(handle: u32, len: usize) -> Option<super::Pin> {
    let mut result = None;
    read(handle, 0, &mut [], Some((len, &mut result)))?.ok()?;
    result
}

fn read(
    handle: u32,
    offset: u64,
    out: &mut [u8],
    loan: Option<(usize, &mut Option<super::Pin>)>,
) -> Option<Result<usize, i32>> {
    let capacity = loan.as_ref().map_or(out.len(), |v| v.0);
    if capacity == 0 || datawin::in_handler() || !active() {
        return None;
    }
    let session = data::session()?;
    let generation = datawin::generation();
    let mut known = None;
    let mut made = 0;
    loop {
        if generation != datawin::generation() {
            return None;
        }
        let mut cache = Guard::try_new()?;
        match cache.data_plan(session.0, handle, known, current, &SHARED) {
            Plan::Ask => {
                drop(cache);
                if offset != 0 {
                    return None;
                }
                let info = snapshot(session, handle)?;
                if capacity < info.1 as usize {
                    return None;
                }
                known = Some(info);
            }
            Plan::NeedPiece { pages } if made < 2 => {
                drop(cache);
                made += 1;
                make_piece(pages);
            }
            Plan::Fill { entry, piece } => {
                let i = entry as usize;
                let e = cache.entries[i];
                let at = cache.pieces[piece].base + e.first as usize * posix_map::PAGE;
                drop(cache);
                let len = e.len as usize;
                let data = e.data.unwrap();
                // SAFETY: the filling entry pins these pages for this reader alone.
                let result = unsafe { data::read_cache(handle, at, len) };
                if generation != datawin::generation() {
                    return None;
                }
                if let Some((_, dst)) = loan {
                    let pin = super::Pin { entry, at, len };
                    if !valid_fill(len, result, || live_generation(data)) {
                        drop(pin);
                        verdict(entry, 2);
                        return None;
                    }
                    FILLS.fetch_add(1, Ordering::Relaxed);
                    verdict(entry, 1);
                    *dst = Some(pin);
                    return Some(Ok(len));
                }
                // SAFETY: the original image still owns the pin.
                let arena = unsafe { core::slice::from_raw_parts_mut(at as *mut u8, len) };
                let good = finish_fill(arena, out, result, || {
                    page(data).checked(
                        data.node as usize,
                        data.stamp,
                        || data::session() == Some(session),
                        || {},
                    )
                });
                if good {
                    FILLS.fetch_add(1, Ordering::Relaxed);
                }
                SHARED.readers[i].store(0, Ordering::Release);
                verdict(entry, if good { 1 } else { 2 });
                return if good || result.is_err() {
                    Some(result)
                } else {
                    None
                };
            }
            Plan::Hit { at, len, entry } => {
                let data = cache.entries[entry as usize].data.unwrap();
                drop(cache);
                if let Some((_, dst)) = loan {
                    let pin = super::Pin { entry, at, len };
                    if !live_generation(data) {
                        return None;
                    }
                    HITS.fetch_add(1, Ordering::Relaxed);
                    *dst = Some(pin);
                    return Some(Ok(len));
                }
                let result = hit(data, at, len, offset, out);
                SHARED.readers[entry as usize].fetch_sub(1, Ordering::AcqRel);
                return result.map(Ok);
            }
            _ => return None,
        }
    }
}

fn live_generation(data: Data) -> bool {
    let session = abi::Handle(data.session.get());
    let channel = Handle::<Channel>::borrowed(session);
    page(data).checked(
        data.node as usize,
        data.stamp,
        || data::session() == Some(session) && sys::channel_info(&channel).is_ok_and(|i| !i.closed),
        || {},
    )
}

fn hit(data: Data, at: usize, len: usize, offset: u64, out: &mut [u8]) -> Option<usize> {
    let session = abi::Handle(data.session.get());
    let channel = Handle::<Channel>::borrowed(session);
    let live = || {
        cfg!(feature = "break-posix-cache-skip-live")
            || sys::channel_info(&channel).is_ok_and(|info| !info.closed)
    };
    let n = len.saturating_sub(offset as usize).min(out.len());
    if n > p::CELL_BYTES {
        return None;
    }
    if n > 0 {
        let record = datawin::Live::enter(crate::change::frame())?;
        let mut cell = datawin::take(datawin::base()?, &record)?;
        let staged = cell.bytes_mut(n);
        // SAFETY: the reader count pins the copy through this function.
        let bytes = unsafe { core::slice::from_raw_parts((at + offset as usize) as *const u8, n) };
        if !page(data).checked(data.node as usize, data.stamp, live, || {
            staged.copy_from_slice(bytes)
        }) {
            return None;
        }
        out[..n].copy_from_slice(staged);
    } else if !page(data).checked(data.node as usize, data.stamp, live, || {}) {
        return None;
    }
    HITS.fetch_add(1, Ordering::Relaxed);
    Some(n)
}
