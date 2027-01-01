// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The calls to the data file service: the session of a native client (init gives the label
//! `proto_data::SERVICE`, so the service is user 0 there), one call at a time from the loop.

use layerd::volume::{BATCH_BYTES, R, Visit, Volume};
use proto_data as p;
use proto_data::Method;
use proto_wire::{Status, Writer};
use rt::handle::{Channel, Handle};
use rt::sys;

pub struct Data {
    pub session: Handle<Channel>,
    /// What the calls cost the loop in time (the loop's calls alone are read; the worker's session
    /// counts its own and nobody reads them).
    pub stats: Stats,
    /// Whether the calls count in `TALLY` (the loop's session does; the threads' own do not).
    #[cfg_attr(not(feature = "steps"), allow(dead_code))]
    counted: bool,
    /// A call answered WALKING waits for the end of the walk (true) or gives the status back.
    walk_waits: core::cell::Cell<bool>,
}

impl Data {
    pub fn new(session: Handle<Channel>) -> Data {
        Data {
            session,
            stats: Stats::default(),
            counted: false,
            walk_waits: core::cell::Cell::new(true),
        }
    }

    /// The session of the loop: its calls are counted for the kind of step that makes them
    /// (`TALLY`, the build with the feature `steps`).
    pub fn of_loop(session: Handle<Channel>) -> Data {
        Data {
            counted: true,
            ..Data::new(session)
        }
    }
}

/// The calls of the loop to the data file service by kind of step (#663).
#[cfg(feature = "steps")]
pub static TALLY: layerd::calls::Tally = layerd::calls::Tally::new();

/// The calls of the loop to the RAM file service (`lower::Ram`) by kind of step, told like the
/// calls to the data file service and judged by nothing.
#[cfg(feature = "steps")]
pub static RAM_TALLY: layerd::calls::Tally = layerd::calls::Tally::new();

/// A call of the loop to the RAM file service waited `ticks`.
#[cfg(feature = "steps")]
pub fn ram_call(ticks: u64) {
    RAM_TALLY.call(0, ticks);
}

/// The loop's step is of the kind `slot` (`layerd::calls`); nothing without the feature `steps`.
pub fn kind(slot: usize) {
    #[cfg(feature = "steps")]
    TALLY.begin(slot);
    #[cfg(feature = "steps")]
    RAM_TALLY.begin(slot);
    #[cfg(not(feature = "steps"))]
    let _ = slot;
}

/// The part of the step that is in progress (`layerd::calls::Tally::detail`).
pub fn detail(detail: u32) {
    #[cfg(feature = "steps")]
    TALLY.detail(detail);
    #[cfg(feature = "steps")]
    RAM_TALLY.detail(detail);
    #[cfg(not(feature = "steps"))]
    let _ = detail;
}

/// The name of a method for the line of the calls: the one of `proto_data`, or none.
#[cfg(feature = "steps")]
struct Called(u16);

#[cfg(feature = "steps")]
impl core::fmt::Display for Called {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match Method::from_number(self.0) {
            Some(m) => write!(f, "{m:?}"),
            None => f.write_str("none"),
        }
    }
}

/// After each step, the line of a kind whose step made more calls than any before.
#[cfg(feature = "steps")]
pub fn tell_calls() {
    if let Some(l) = TALLY.end() {
        rt::println!(
            "layerd: calls kind {} ({}): {} to the data file service in a step, waited {} ticks, the longest {} ticks (method {}, {}), step {}; {} steps, {} calls so far",
            l.slot,
            layerd::calls::slot_name(l.slot),
            l.calls,
            l.waited,
            l.longest,
            l.method,
            Called(l.method),
            l.detail,
            l.steps,
            l.total
        );
    }
    if let Some(l) = RAM_TALLY.end() {
        rt::println!(
            "layerd: ramfs calls kind {} ({}): {} to the RAM file service in a step, waited {} ticks, the longest {} ticks, step {}; {} steps, {} calls so far",
            l.slot,
            layerd::calls::slot_name(l.slot),
            l.calls,
            l.waited,
            l.longest,
            l.detail,
            l.steps,
            l.total
        );
    }
}

/// The calls to the data file service and the time spent waiting for their answers, in ticks: the
/// measurement of the build of the index (`layerd: datafs ...` at READY) says how much of it the
/// disk took. One thread uses it, so the cells are plain.
#[derive(Default)]
pub struct Stats {
    calls: core::cell::Cell<u32>,
    waited: core::cell::Cell<u64>,
    /// The longest call since `begin_step`: its time and its method.
    step_longest: core::cell::Cell<u64>,
    step_method: core::cell::Cell<u16>,
}

impl Stats {
    /// The calls made and the ticks waited for them since the start.
    pub fn totals(&self) -> (u32, u64) {
        (self.calls.get(), self.waited.get())
    }

    /// A step of the loop begins: the longest call of the step is looked for anew.
    pub fn begin_step(&self) {
        self.step_longest.set(0);
        self.step_method.set(0);
    }

    /// The method of the longest call of the step since `begin_step` (0 when it made none).
    pub fn step_method(&self) -> u16 {
        self.step_method.get()
    }

    fn record(&self, method: u16, ticks: u64) {
        self.calls.set(self.calls.get().wrapping_add(1));
        self.waited.set(self.waited.get().saturating_add(ticks));
        if ticks >= self.step_longest.get() {
            self.step_longest.set(ticks);
            self.step_method.set(method);
        }
    }
}

/// The name of a method of the data file service for a line of the measurement.
pub fn method_name(method: u16) -> &'static str {
    match Method::from_number(method) {
        Some(Method::Open) => "OPEN",
        Some(Method::Close) => "CLOSE",
        Some(Method::Stat) => "STAT",
        Some(Method::Readdir) => "READDIR",
        Some(Method::Mkdir | Method::MkdirNumbered) => "MKDIR",
        Some(Method::Writers) => "WRITERS",
        Some(Method::ReadOnly) => "READ_ONLY",
        Some(Method::ReadWrite) => "READ_WRITE",
        Some(_) => "other call",
        None if method == 0 => "no call (the CPU)",
        None => "unknown",
    }
}

/// The pause between two asks of a call the data service answers WALKING.
const WALKING_PAUSE_NS: u64 = 20_000_000;

struct Buf {
    bytes: [u8; abi::MESSAGE_MAX],
    len: usize,
}

impl Data {
    fn exchange(
        &self,
        build: impl FnOnce(&mut Writer) -> Result<(), Status>,
    ) -> R<(sys::Reply, Buf)> {
        let mut w = Writer::new();
        build(&mut w)?;
        let method = u16::from_le_bytes([w.as_bytes()[0], w.as_bytes()[1]]);
        let mut announced = false;
        loop {
            let sent = rt::time::now();
            let answer = sys::send(&self.session, w.as_bytes());
            let waited = rt::time::now().saturating_sub(sent);
            self.stats.record(method, waited);
            #[cfg(feature = "steps")]
            if self.counted {
                TALLY.call(method, waited);
            }
            let reply = match answer {
                Ok(reply) => reply,
                Err(abi::Error::PeerClosed) => {
                    rt::println!("layerd: the data file service went, ending for a new instance");
                    sys::process_exit(crate::DATA_GONE)
                }
                Err(e) => return Err(Status::Kernel(e)),
            };
            let mut buf = Buf {
                bytes: [0; abi::MESSAGE_MAX],
                len: 0,
            };
            buf.len = reply.bytes(&mut buf.bytes).len();
            // The data service walks its volume (the stop before was not clean) and holds back the
            // calls that change the tree. A caller that asked to wait has the call asked again
            // after a pause; the step of the loop that clears `work/` takes the status and asks
            // again in a later step.
            if buf.len >= 4
                && u32::from_le_bytes([buf.bytes[0], buf.bytes[1], buf.bytes[2], buf.bytes[3]])
                    == p::WALKING
            {
                if !self.walk_waits.get() {
                    return Err(Status::Unknown(p::WALKING));
                }
                if !announced {
                    announced = true;
                    rt::println!("layerd: the data service walks its volume, the call waits");
                }
                self.wait_walk_end();
                continue;
            }
            p::reply(&buf.bytes[..buf.len])?;
            return Ok((reply, buf));
        }
    }

    /// The call was answered WALKING: WAIT for the end of the walk, with a copy of a channel of this
    /// thread to be notified on (the service keeps it and tells it when the walk is over), and
    /// the call goes again. The wait is rechecked every 250 ms (the service may have ended with the
    /// copy), and a service that does not know WAIT (series 0.8), or any other trouble with the wait,
    /// is a pause of 20 ms as before.
    fn wait_walk_end(&self) {
        use abi::Rights;
        let level = crate::worker::LEVEL;
        let Ok(channel) = sys::channel_create(level) else {
            return pause(WALKING_PAUSE_NS);
        };
        let Ok(timer) = sys::timer_create(&channel, level) else {
            return pause(WALKING_PAUSE_NS);
        };
        let label = (1 << 62) | p::WALK_TICKET;
        let mut armed = false;
        loop {
            let mut w = Writer::new();
            if p::wait(p::WALK_TICKET, &mut w).is_err() {
                return pause(WALKING_PAUSE_NS);
            }
            let sent = if armed {
                sys::send(&self.session, w.as_bytes())
            } else {
                let Ok(copy) =
                    sys::handle_label(&channel, Rights::NOTIFY | Rights::TRANSFER, label, level)
                else {
                    return pause(WALKING_PAUSE_NS);
                };
                sys::send_handles(&self.session, w.as_bytes(), [copy.erase()])
                    .map_err(|refused| refused.error)
            };
            let Ok(reply) = sent else {
                return pause(WALKING_PAUSE_NS);
            };
            let mut bytes = [0u8; abi::MESSAGE_MAX];
            let status = reply
                .bytes(&mut bytes)
                .get(..4)
                .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
            match status {
                Some(0) => return,
                Some(s) if s == p::WALKING => armed = true,
                _ => return pause(WALKING_PAUSE_NS),
            }
            // Held: the service tells this channel when the walk is over; a timer asks again.
            let until = rt::time::ticks_to_ns(rt::time::now()) + 250_000_000;
            if sys::timer_set(&timer, until).is_err() {
                return pause(WALKING_PAUSE_NS);
            }
            loop {
                match sys::receive(&channel) {
                    Ok(sys::Received::Notification {
                        source: abi::Source::Session,
                        label: l,
                        bits,
                        ..
                    }) if l == label && bits & 1 != 0 => {
                        // The service told once and dropped its copy: the next WAIT brings another.
                        let _ = sys::timer_cancel(&timer);
                        return;
                    }
                    Ok(sys::Received::Notification {
                        source: abi::Source::Timer,
                        ..
                    }) => break,
                    Ok(_) => {}
                    Err(_) => return pause(WALKING_PAUSE_NS),
                }
            }
        }
    }

    fn call(&self, build: impl FnOnce(&mut Writer) -> Result<(), Status>) -> R<Buf> {
        self.exchange(build).map(|(_, buf)| buf)
    }
}

/// Waits `ns` nanoseconds on a timer of its own channel (a call that is answered WALKING is asked
/// again after it). Without a timer the wait is a yield.
fn pause(ns: u64) {
    let until = rt::time::ticks_to_ns(rt::time::now()) + ns;
    let Ok(channel) = sys::channel_create(crate::worker::LEVEL) else {
        let _ = sys::yield_now();
        return;
    };
    let Ok(timer) = sys::timer_create(&channel, crate::worker::LEVEL) else {
        let _ = sys::yield_now();
        return;
    };
    if sys::timer_set(&timer, until).is_err() {
        let _ = sys::yield_now();
        return;
    }
    while !rt::time::reached(until) {
        if sys::receive(&channel).is_err() {
            break;
        }
    }
}

/// The build for `cargo xtask layer-cut` prints the line of its point and stops there for good: the
/// host kills the machine on the line and starts it again on the same disk.
pub fn stop(point: u8) -> ! {
    rt::println!("layerd: cut point {point}");
    let held = sys::channel_create(crate::worker::LEVEL);
    loop {
        if let Ok(channel) = &held {
            let _ = sys::receive(channel);
        } else {
            core::hint::spin_loop();
        }
    }
}

impl Data {
    /// WINDOW with a copy of `memory` that has MAP_READ, MAP_WRITE and TRANSFER (the worker's).
    pub fn window(&mut self, memory: &rt::handle::Handle<rt::handle::Memory>) -> R<()> {
        let copy = sys::handle_duplicate(
            memory,
            abi::Rights::MAP_READ | abi::Rights::MAP_WRITE | abi::Rights::TRANSFER,
        )
        .map_err(Status::Kernel)?;
        let mut w = Writer::new();
        p::window(&mut w)?;
        let reply = sys::send_handles(&self.session, w.as_bytes(), [copy.erase()])
            .map_err(|refused| Status::Kernel(refused.error))?;
        let mut bytes = [0u8; abi::MESSAGE_MAX];
        let len = reply.bytes(&mut bytes).len();
        p::reply(&bytes[..len]).map(drop)
    }

    /// PREAD_INTO of up to `count` bytes at `offset` of `handle` into the cell `cell` of the window;
    /// the count read.
    pub fn pread_cell(&mut self, handle: u32, offset: u64, cell: u32, count: usize) -> R<usize> {
        let part = p::Part {
            handle,
            count: count as u32,
            offset,
            cell,
            flags: 0,
            lease: 0,
        };
        let buf = self.call(|w| p::pread_into(&part, w))?;
        let mut r = p::reply(&buf.bytes[..buf.len])?;
        let got = r.u32()? as usize;
        let flags = r.u32()?;
        let _lease = r.u32()?;
        if flags & p::LAPSED != 0 {
            return Err(Status::Unknown(p::IO));
        }
        Ok(got)
    }

    /// PWRITE_FROM of `count` bytes of the first cell at `offset` of `handle`, one part with no
    /// lease; the count written.
    pub fn part(&mut self, handle: u32, offset: u64, count: usize) -> R<usize> {
        let part = p::Part {
            handle,
            count: count as u32,
            offset,
            cell: 0,
            flags: 0,
            lease: 0,
        };
        let buf = self.call(|w| p::pwrite_from(&part, &[], w))?;
        let mut r = p::reply(&buf.bytes[..buf.len])?;
        let wrote = r.u32()? as usize;
        let flags = r.u32()?;
        let _lease = r.u32()?;
        // A part that lapsed wrote nothing that can be counted on.
        if flags & p::LAPSED != 0 {
            return Err(Status::Unknown(p::IO));
        }
        Ok(wrote)
    }
}

impl Volume for Data {
    type Pass = rt::handle::Handle<rt::handle::Any>;

    fn walk_waits(&mut self, wait: bool) {
        self.walk_waits.set(wait);
    }

    fn open(&mut self, path: &[u8], flags: u32, mode: u32) -> R<u32> {
        let buf = self.call(|w| p::open(path, flags, mode, w))?;
        let mut r = p::reply(&buf.bytes[..buf.len])?;
        r.u32()
    }

    fn open_into(&mut self, place: u32, pid: u32, flags: u32, path: &[u8]) -> R<()> {
        self.call(|w| {
            p::open_into(
                &p::OpenInto {
                    handle: place,
                    pid,
                    flags,
                    mode: 0,
                    path,
                },
                w,
            )
        })
        .map(drop)
    }

    fn open_numbered(&mut self, path: &[u8], flags: u32, mode: u32, ino: u64) -> R<u32> {
        let buf = self.call(|w| p::open_numbered(path, flags, mode, ino, w))?;
        let mut r = p::reply(&buf.bytes[..buf.len])?;
        r.u32()
    }

    fn truncate(&mut self, handle: u32, size: u64) -> R<()> {
        self.call(|w| p::truncate(handle, size, w)).map(drop)
    }

    fn chmod(&mut self, path: &[u8], mode: u32) -> R<()> {
        self.call(|w| p::chmod(path, mode, w)).map(drop)
    }

    fn chown(&mut self, path: &[u8], uid: u32, gid: u32) -> R<()> {
        self.call(|w| p::chown(path, uid, gid, w)).map(drop)
    }

    fn utimens(&mut self, path: &[u8], atime: i64, mtime: i64) -> R<()> {
        self.call(|w| {
            p::utimens(
                path,
                p::TimeSpec::from_word(atime)?,
                p::TimeSpec::from_word(mtime)?,
                w,
            )
        })
        .map(drop)
    }

    fn close(&mut self, handle: u32) -> R<()> {
        self.call(|w| p::handle_call(Method::Close, handle, w))
            .map(drop)
    }

    fn read(&mut self, handle: u32, out: &mut [u8]) -> R<usize> {
        let count = out.len().min(p::MAX_READ) as u32;
        let buf = self.call(|w| p::read(handle, count, w))?;
        let mut r = p::reply(&buf.bytes[..buf.len])?;
        let n = r.u32()? as usize;
        let bytes = r.bytes(n)?;
        let take = n.min(out.len());
        out[..take].copy_from_slice(&bytes[..take]);
        Ok(take)
    }

    fn write(&mut self, handle: u32, bytes: &[u8]) -> R<usize> {
        let part = &bytes[..bytes.len().min(900)];
        let buf = self.call(|w| p::write(handle, part, w))?;
        let mut r = p::reply(&buf.bytes[..buf.len])?;
        Ok(r.u32()? as usize)
    }

    fn fsync(&mut self, handle: u32) -> R<()> {
        self.call(|w| p::handle_call(Method::Fsync, handle, w))
            .map(drop)
    }

    fn stat(&mut self, path: &[u8]) -> R<p::Stat> {
        let buf = self.call(|w| p::path_call(Method::Stat, path, w))?;
        let mut r = p::reply(&buf.bytes[..buf.len])?;
        let bytes = r.bytes(p::STAT_LEN)?;
        p::Stat::from_bytes(bytes)
    }

    fn mkdir(&mut self, path: &[u8], mode: u32) -> R<()> {
        self.call(|w| p::mkdir(path, mode, w)).map(drop)
    }

    fn mkdir_numbered(&mut self, path: &[u8], mode: u32, ino: u64) -> R<()> {
        self.call(|w| p::mkdir_numbered(path, mode, ino, w))
            .map(drop)
    }

    fn cut(&mut self, point: u8) {
        stop(point)
    }

    fn rename(&mut self, from: &[u8], to: &[u8]) -> R<()> {
        self.call(|w| p::rename(from, to, w)).map(drop)
    }

    fn unlink(&mut self, path: &[u8]) -> R<()> {
        self.call(|w| p::path_call(Method::Unlink, path, w))
            .map(drop)
    }

    fn rmdir(&mut self, path: &[u8]) -> R<()> {
        self.call(|w| p::path_call(Method::Rmdir, path, w))
            .map(drop)
    }

    fn read_only(&mut self, path: &[u8]) -> R<()> {
        self.call(|w| p::path_call(Method::ReadOnly, path, w))
            .map(drop)
    }

    fn read_write(&mut self, path: &[u8]) -> R<()> {
        self.call(|w| p::path_call(Method::ReadWrite, path, w))
            .map(drop)
    }

    fn writers(&mut self, path: &[u8]) -> R<u32> {
        let buf = self.call(|w| p::path_call(Method::Writers, path, w))?;
        let mut r = p::reply(&buf.bytes[..buf.len])?;
        r.u32()
    }

    fn read_dir(&mut self, handle: u32, visit: Visit<'_>) -> R<bool> {
        let buf = self.call(|w| p::handle_call(Method::Readdir, handle, w))?;
        let r = p::reply(&buf.bytes[..buf.len])?;
        let mut entries = p::read_dir_reply(r)?;
        while let Some(e) = entries.next_entry()? {
            visit(e.ino, e.kind, e.name);
        }
        Ok(entries.more)
    }

    fn read_dir_raw(&mut self, handle: u32, out: &mut [u8; BATCH_BYTES]) -> R<(usize, bool)> {
        let buf = self.call(|w| p::handle_call(Method::Readdir, handle, w))?;
        let mut r = p::reply(&buf.bytes[..buf.len])?;
        let more = match r.u32()? {
            0 => false,
            1 => true,
            _ => return Err(Status::BadSize),
        };
        let rest = r.bytes(r.left())?;
        out[..rest.len()].copy_from_slice(rest);
        Ok((rest.len(), more))
    }

    fn read_dir_attr_raw(&mut self, handle: u32, out: &mut [u8; BATCH_BYTES]) -> R<(usize, bool)> {
        let buf = self.call(|w| p::handle_call(Method::ReaddirAttr, handle, w))?;
        let mut r = p::reply(&buf.bytes[..buf.len])?;
        let more = match r.u32()? {
            0 => false,
            1 => true,
            _ => return Err(Status::BadSize),
        };
        let rest = r.bytes(r.left())?;
        out[..rest.len()].copy_from_slice(rest);
        Ok((rest.len(), more))
    }

    fn load_begin(&mut self, layer: u8, root: &[u8; 32]) -> R<bool> {
        Ok(crate::hasher::load_begin(layer, root))
    }

    fn load_poll(&mut self) -> R<layerd::volume::LoadPoll> {
        Ok(crate::hasher::load_poll())
    }

    fn load_chunk(&self) -> Option<&layerd::feed::Chunk> {
        crate::hasher::load_chunk()
    }

    fn load_release(&mut self) {
        crate::hasher::load_release()
    }

    fn load_opaque(&self, line: u64) -> bool {
        crate::hasher::load_opaque(line)
    }

    fn load_root_opaque(&self) -> bool {
        crate::hasher::load_root_opaque()
    }

    fn load_cancel(&mut self) {
        crate::hasher::load_cancel()
    }

    /// The pass of a description the data thread took from the answer of an EXPORT.
    fn adopt_pass(&mut self, raw: u64) -> Option<Self::Pass> {
        (raw != 0).then(|| rt::handle::Handle::from_raw(abi::Handle(raw)))
    }

    fn export(&mut self, handle: u32) -> R<Self::Pass> {
        let (mut reply, _) = self.exchange(|w| p::handle_call(Method::Export, handle, w))?;
        reply.handles.take_any(0).map_err(|_| Status::BadSize)
    }
}
