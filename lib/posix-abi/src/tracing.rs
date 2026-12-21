// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The time stamps of the process along the packet path (lib/trace, the
//! feature `trace`): the calls of the sockets and `epoll_pwait` of the layer,
//! and the points of a stack in the process (`stafeto_trace_*` of
//! libc.so). The first record registers the dump of the ring, which the
//! process writes to its standard error as it exits. Without the feature
//! every function is empty.

#[cfg(feature = "trace")]
pub fn worker_publish(group: usize, values: &[u64]) -> Option<()> {
    use proto_process::{VERSION, WORKER_PAGE, WORKER_WINDOW};
    use proto_wire::{Header, Reader, Writer};
    use trace::snapshot::{Page, Sample, VALUES};
    if group > 2 || values.len() > VALUES || !crate::fast::claimed() {
        return None;
    }
    let mut w = Writer::new();
    Header::new(WORKER_PAGE, VERSION).write(&mut w).ok()?;
    let reply = crate::process::send_again(&w).ok()?;
    let mut buf = [0; rt::abi::MESSAGE_MAX];
    let mut r = Reader::new(reply.bytes(&mut buf));
    if !reply.handles.is_empty() || r.u32().ok()? != 0 {
        return None;
    }
    let serial = r.u32().ok()?;
    let generation = r.u64().ok()?;
    // SAFETY: the service maps the page at registration. The sole fast
    // stack owner cannot fork and writes only from its event loop.
    let page = unsafe { &*(WORKER_WINDOW as *const Page) };
    if page.cells() == 0 {
        page.init(3);
    }
    let start = page.read(group).map_or_else(rt::time::now, |s| s.start);
    let mut s = Sample {
        serial,
        generation,
        start,
        ..Default::default()
    };
    s.values[..values.len()].copy_from_slice(values);
    page.publish(group, &s);
    Some(())
}

#[cfg(feature = "trace")]
pub fn worker_probe() -> Option<()> {
    use proto_process::{TRACE_SLOT, VERSION, WORKER_PAGE, WORKER_WINDOW};
    use proto_wire::{Header, Reader, Writer};
    let mut w = Writer::new();
    Header::new(TRACE_SLOT, VERSION).write(&mut w).ok()?;
    w.u32(0).ok()?;
    w.u64(0).ok()?;
    let mut buf = [0; rt::abi::MESSAGE_MAX];
    let reply = crate::process::send_again(&w).ok()?;
    if Reader::new(reply.bytes(&mut buf)).u32().ok()? != proto_process::PERMISSION {
        return None;
    }
    let mut w = Writer::new();
    Header::new(WORKER_PAGE, VERSION).write(&mut w).ok()?;
    let first = crate::process::send_again(&w).ok()?;
    let second = crate::process::send_again(&w).ok()?;
    if first.len != 24
        || second.len != 24
        || !first.handles.is_empty()
        || !second.handles.is_empty()
        || first.words[..3] != second.words[..3]
        || first.words[0] as u32 != 0
    {
        return None;
    }
    // SAFETY: WORKER_PAGE installed the writable page in this process.
    let page = unsafe { &*(WORKER_WINDOW as *const trace::snapshot::Page) };
    page.init(1);
    let mut s = trace::snapshot::Sample {
        serial: 0,
        generation: 1,
        start: rt::time::now(),
        ..Default::default()
    };
    s.values[0] = 42;
    page.publish(0, &s);
    Some(())
}

#[cfg(feature = "trace")]
mod on {
    use core::sync::atomic::{AtomicBool, Ordering::Relaxed};

    unsafe extern "C" {
        fn atexit(f: extern "C" fn()) -> i32;
        fn getpid() -> i32;
        fn calloc(n: usize, size: usize) -> *mut u8;
        fn write(fd: i32, bytes: *const u8, len: usize) -> isize;
    }

    static REGISTERED: AtomicBool = AtomicBool::new(false);

    extern "C" fn at_exit() {
        // SAFETY: plain calls of the C library.
        let pid = unsafe { getpid() };
        let mut label = [b'w'; 12];
        let mut n = 1;
        let mut digits = [0u8; 10];
        let (mut v, mut d) = (pid.max(0) as u32, 0);
        loop {
            digits[d] = b'0' + (v % 10) as u8;
            d += 1;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        while d > 0 {
            d -= 1;
            label[n] = digits[d];
            n += 1;
        }
        let label = core::str::from_utf8(&label[..n]).unwrap_or("w");
        trace::dump(label, 12_288, |line| {
            let mut text = [0u8; 96];
            text[..line.len()].copy_from_slice(line.as_bytes());
            text[line.len()] = b'\n';
            // SAFETY: the bytes are ours; a lost line is a lost record.
            unsafe { write(2, text.as_ptr(), line.len() + 1) };
        });
    }

    pub fn point(id: u8, key: u32) {
        if !REGISTERED.swap(true, Relaxed) {
            trace::set_frequency(rt::time::frequency());
            // SAFETY: plain calls of the C library; the ring lives for ever. A process that
            // makes no record (a shell) takes no memory for it.
            unsafe {
                let ring = calloc(trace::RECORDS * 2, 8);
                if !ring.is_null() {
                    trace::install(ring.cast());
                }
                atexit(at_exit)
            };
        }
        trace::point(id, key);
    }

    pub fn frame(id: u8, frame: &[u8], from_client: bool) {
        if let Some(key) = trace::frame_key(frame, from_client) {
            point(id, key);
        }
    }
}

#[cfg(feature = "trace")]
pub use on::{frame, point};

/// A record of `id` with `key`.
#[cfg(not(feature = "trace"))]
#[inline(always)]
pub fn point(_: u8, _: u32) {}

/// A record of `id` keyed by the segment in `frame`.
#[cfg(not(feature = "trace"))]
#[inline(always)]
pub fn frame(_: u8, _: &[u8], _: bool) {}
