// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The guest probe of the display service (`gpu`, services/virtio-gpu). A
//! client of init whose role the byte of its own arguments names:
//!
//! - `o`, the owner: OPEN of the free screen, a pattern in the buffer and
//!   FLUSH of all of it, a line with the CRC-32 of the pattern's colours
//!   that xtask compares with a screenshot of QEMU; then a rectangle
//!   inside the screen in another colour and FLUSH of that alone (its
//!   offset `y * stride + x * 4` is checked by the second screenshot);
//!   rectangles outside the screen refused; a second OPEN, from the same
//!   session and from a clone, gets BUSY; the owner's session cannot OPEN
//!   or CLONE and a `Display` session cannot FLUSH or CLOSE; the owner
//!   takes PIPELINES (the two records of the display) and SOURCE (the pool
//!   and the cursor's picture, each once, as objects of the right size
//!   that are zero); then LAYERS: a pattern drawn in the pool is shown
//!   (source 2) and the target comes back (source 1), each with a line of
//!   the CRC that xtask compares with a screenshot and with the device's
//!   trace of SET_SCANOUT, and the cursor is bound (source 3) and moved
//!   three times, which xtask reads in the trace of the cursor's
//!   commands. It ends holding the screen: the end of the process returns
//!   it.
//! - `s`, the second: asks for the screen until it has seen it BUSY and
//!   then free again, which is after the owner ended; the buffer it finds
//!   is all zero. It shows a pattern and CLOSEs the screen: a FLUSH of the
//!   closed session is REVOKED, and the next OPEN finds the screen free
//!   (CLEARING while it returns, if it comes early) with the buffer it
//!   maps all zero again. Then it kills the service (CRASH): a FLUSH
//!   of the old owner's session gets the channel's refusal, and a new
//!   session from init opens the screen of the new instance.
//!
//! Each check prints its line, and the last says `gpu-probe: ok`; xtask
//! reads them.

#![no_std]
#![no_main]

use abi::{Access, Error, MESSAGE_MAX, Rights};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use proto_gpu::{
    BUSY, CLEARING, FRAME_FAILED, FRAME_SHOWN, INVALID, LIMIT, LayerRow, Layers, Method, Mode,
    NO_INPUT, NOT_ALLOWED, PIPELINE_CURSOR, PIPELINE_PRIMARY, Pipelines, REVOKED, Rect,
    SOURCE_CURSOR, SOURCE_KIND_CURSOR, SOURCE_KIND_POOL, SOURCE_POOL, SOURCE_TARGET, Screen,
    SourceInfo, code,
};
use proto_init::ServiceArgs;
use proto_wire::{Status, Writer};
use rt::handle::{Channel, Memory, Resource};
use rt::wait::Waiter;
use rt::{Handle, sys, time};

rt::entry!(main);

/// The screen's mode as OPEN reported it (`open` stores it): every size the probe draws or
/// checks is the driver's, and the host checks the lines the probe prints against the mode it
/// asked the device for.
static MODE_WIDTH: AtomicU32 = AtomicU32::new(Mode::DEFAULT.width);
static MODE_HEIGHT: AtomicU32 = AtomicU32::new(Mode::DEFAULT.height);

/// The bytes of the screen's buffer object as OPEN gave it (`open` stores it): what the image's
/// table gave the driver, 1 MiB in the images that ship and 4 MiB in the probe table of a
/// screen above 1 MiB; the pool's object has as many.
static BUFFER_SIZE: AtomicU64 = AtomicU64::new(0);

fn buffer_size() -> u64 {
    BUFFER_SIZE.load(Ordering::Relaxed)
}

fn mode() -> Mode {
    Mode::new(
        MODE_WIDTH.load(Ordering::Relaxed),
        MODE_HEIGHT.load(Ordering::Relaxed),
    )
}

fn width() -> u32 {
    mode().width
}

fn height() -> u32 {
    mode().height
}

/// Where the probe maps the screen's buffer, one address for each OPEN.
const FB_AT: usize = 0x20_0000_0000;
const FB_STEP: usize = 0x100_0000;
/// The pause after a frame for the host to photograph it, when the run
/// has the wall clock; the retry period of an OPEN that is told to ask
/// again; the longest wait for the screen.
const SNAPSHOT_NS: u64 = if cfg!(feature = "quick") {
    0
} else {
    2_500_000_000
};
const RETRY_NS: u64 = 5_000_000;
/// The pause between the moves of the cursor, so that the device's queue
/// returns each before the next: the trace then has one move for each.
const MOVE_PAUSE_NS: u64 = if cfg!(feature = "quick") {
    0
} else {
    300_000_000
};
/// The label of the handle the driver tells a frame's end through.
const FRAME_LABEL: u64 = 7;
/// The longest wait for the end of a frame.
const FRAME_NS: u64 = 10_000_000_000;
const WAIT_NS: u64 = 60_000_000_000;

fn main(_: u64) -> u64 {
    let Ok(mut start) = rt::startup() else {
        return 1;
    };
    if let Ok(console) = start.take::<Resource>("console") {
        rt::console::set(console);
    }
    let own = ServiceArgs::read(start.args()).map_or(&[][..], |a| a.own);
    let level = sys::thread_info(&start.thread).map_or(1, |info| info.base);
    let Ok(channel) = sys::channel_create(level) else {
        return 1;
    };
    let Ok(waiter) = Waiter::new(&channel, 0, level) else {
        return 1;
    };
    let probe = Probe {
        process: &start.process,
        parent: &start.parent,
        channel,
        waiter,
        level,
        maps: 0,
    };
    let result = match own {
        b"o" => probe.owner(),
        b"s" => probe.second(),
        _ => Err("an unknown role"),
    };
    match result {
        Ok(()) => {
            rt::println!("gpu-probe: ok");
            0
        }
        Err(reason) => {
            rt::println!("gpu-probe: failed: {reason}");
            2
        }
    }
}

/// What a request to the service came to.
#[derive(Debug, PartialEq, Eq)]
enum Fail {
    /// The service's refusal.
    Status(Status),
    /// The kernel's: the channel closed, for one.
    Kernel(Error),
    /// A reply that is none.
    Bad(&'static str),
}

/// An open screen: what OPEN gave.
struct Opened {
    screen: Screen,
    status: Status,
    buffer: Handle<Memory>,
    owner: Handle<Channel>,
}

struct Probe<'a> {
    process: &'a Handle<rt::handle::Process>,
    parent: &'a Handle<Channel>,
    channel: Handle<Channel>,
    waiter: Waiter,
    level: u8,
    maps: usize,
}

/// One request, and the status of its reply with the reply's handles.
fn call(session: &Handle<Channel>, request: &[u8]) -> Result<(Status, sys::Reply), Fail> {
    let reply = sys::send(session, request).map_err(Fail::Kernel)?;
    let mut buffer = [0; MESSAGE_MAX];
    let bytes = reply.bytes(&mut buffer);
    let word = bytes.get(..4).ok_or(Fail::Bad("a short reply"))?;
    let status = Status::from_code(u32::from_le_bytes([word[0], word[1], word[2], word[3]]));
    Ok((status, reply))
}

/// A request of the header alone; Ok for status 0.
fn plain(session: &Handle<Channel>, method: Method) -> Result<(), Fail> {
    match call(session, &method.header().bytes())? {
        (Status::Ok, _) => Ok(()),
        (status, _) => Err(Fail::Status(status)),
    }
}

/// OPEN: the screen and its handles, or the service's refusal.
fn open(session: &Handle<Channel>) -> Result<Opened, Fail> {
    let (status, mut reply) = call(session, &Method::Open.header().bytes())?;
    if status != Status::Ok && status != code(NO_INPUT) {
        return Err(Fail::Status(status));
    }
    let mut buffer = [0; MESSAGE_MAX];
    let bytes = reply.bytes(&mut buffer);
    let (_, screen) = Screen::read(bytes).map_err(|_| Fail::Bad("OPEN's reply"))?;
    let reported = screen
        .mode()
        .map_err(|_| Fail::Bad("OPEN's screen is no mode"))?;
    MODE_WIDTH.store(reported.width, Ordering::Relaxed);
    MODE_HEIGHT.store(reported.height, Ordering::Relaxed);
    let (Ok(buffer), Ok(owner)) = (
        reply.handles.take::<Memory>(0),
        reply.handles.take::<Channel>(1),
    ) else {
        return Err(Fail::Bad("OPEN's handles"));
    };
    if !reply.handles.is_empty() && reply.handles.len() != 2 {
        return Err(Fail::Bad("OPEN's handle count"));
    }
    BUFFER_SIZE.store(
        sys::memory_info(&buffer)
            .map_err(|_| Fail::Bad("OPEN's buffer"))?
            .size,
        Ordering::Relaxed,
    );
    Ok(Opened {
        screen,
        status,
        buffer,
        owner,
    })
}

/// PIPELINES: the records of the display, or the service's refusal.
fn pipelines(session: &Handle<Channel>) -> Result<Pipelines, Fail> {
    let (status, reply) = call(session, &Method::Pipelines.header().bytes())?;
    if status != Status::Ok {
        return Err(Fail::Status(status));
    }
    let mut buffer = [0; MESSAGE_MAX];
    Pipelines::read(reply.bytes(&mut buffer)).map_err(|_| Fail::Bad("PIPELINES' reply"))
}

/// SOURCE of `kind`: the layout of the source and its memory object, or the
/// service's refusal.
fn source(session: &Handle<Channel>, kind: u32) -> Result<(SourceInfo, Handle<Memory>), Fail> {
    let mut w = Writer::new();
    Method::Source
        .header()
        .write(&mut w)
        .map_err(Fail::Status)?;
    w.u32(kind).map_err(Fail::Status)?;
    let (status, mut reply) = call(session, w.as_bytes())?;
    if status != Status::Ok {
        return Err(Fail::Status(status));
    }
    let mut buffer = [0; MESSAGE_MAX];
    let info =
        SourceInfo::read(reply.bytes(&mut buffer)).map_err(|_| Fail::Bad("SOURCE's reply"))?;
    // `take` leaves the slot in the count: the count is read first.
    if reply.handles.len() != 1 {
        return Err(Fail::Bad("SOURCE's handle count"));
    }
    let object = reply
        .handles
        .take::<Memory>(0)
        .map_err(|_| Fail::Bad("SOURCE's handle"))?;
    Ok((info, object))
}

/// FLUSH of `rect` through the owner's session.
fn flush(owner: &Handle<Channel>, rect: Rect) -> Result<(), Fail> {
    let mut w = Writer::new();
    rect.write(&mode(), &mut w).map_err(Fail::Status)?;
    match call(owner, w.as_bytes())? {
        (Status::Ok, _) => Ok(()),
        (status, _) => Err(Fail::Status(status)),
    }
}

/// FLUSH of four numbers as they are, which `Rect::write` would refuse.
fn flush_raw(owner: &Handle<Channel>, numbers: [u32; 4]) -> Result<(), Fail> {
    let mut w = Writer::new();
    Method::Flush.header().write(&mut w).map_err(Fail::Status)?;
    for n in numbers {
        w.u32(n).map_err(Fail::Status)?;
    }
    match call(owner, w.as_bytes())? {
        (Status::Ok, _) => Ok(()),
        (status, _) => Err(Fail::Status(status)),
    }
}

/// The CRC-32 of IEEE 802.3 (the polynomial 0xEDB88320 reflected), the one
/// xtask computes over a screenshot's colours.
struct Crc(u32);

const TABLE: [u32; 256] = {
    let mut table = [0; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

impl Crc {
    fn new() -> Crc {
        Crc(0xFFFF_FFFF)
    }

    fn byte(&mut self, b: u8) {
        self.0 = TABLE[((self.0 ^ u32::from(b)) & 0xFF) as usize] ^ (self.0 >> 8);
    }

    fn finish(&self) -> u32 {
        !self.0
    }
}

/// The CRC of the screen's points as red, green and blue bytes in
/// scanline order.
fn screen_crc(points: &[u32]) -> u32 {
    let mut crc = Crc::new();
    for &p in points {
        crc.byte((p >> 16) as u8);
        crc.byte((p >> 8) as u8);
        crc.byte(p as u8);
    }
    crc.finish()
}

/// The colour of the point (x, y) of the pattern.
fn pattern(x: u32, y: u32) -> u32 {
    let r = x * 255 / (width() - 1);
    let g = y * 255 / (height() - 1);
    let b = (x ^ y) & 0xFF;
    r << 16 | g << 8 | b
}

/// The points of the screen in the buffer mapped at `at`.
fn points(at: usize) -> &'static mut [u32] {
    // SAFETY: `map` mapped the buffer's object, read and write, at `at`;
    // the probe is its only user, in one thread.
    unsafe {
        core::slice::from_raw_parts_mut(at as *mut u32, (mode().stride() / 4 * height()) as usize)
    }
}

impl Probe<'_> {
    fn sleep(&self, ns: u64) {
        if ns == 0 {
            return;
        }
        let deadline = time::ticks_to_ns(time::now()).saturating_add(ns);
        while let Ok(rt::wait::Waited::Got(_)) = self.waiter.receive_until(&self.channel, deadline)
        {
        }
    }

    fn display(&self) -> Result<Handle<Channel>, &'static str> {
        rt::service::connect(self.parent, "gpu").map_err(|_| "connect to gpu")
    }

    /// Maps the buffer of `opened` at the next address; the points.
    fn map(&mut self, opened: &Opened) -> Result<&'static mut [u32], &'static str> {
        let at = FB_AT + self.maps * FB_STEP;
        self.maps += 1;
        sys::mem_map(
            self.process,
            &opened.buffer,
            0,
            buffer_size(),
            at,
            Access::ReadWrite,
        )
        .map_err(|_| "map the buffer")?;
        Ok(points(at))
    }

    /// OPEN until the service stops saying CLEARING (it is being set up, or
    /// the last owner's buffer is being cleared): `saw` says whether it
    /// did. Any other refusal is the answer.
    fn open_when_clear(&self, session: &Handle<Channel>) -> Result<Opened, Fail> {
        let end = time::ticks_to_ns(time::now()).saturating_add(WAIT_NS);
        loop {
            match open(session) {
                Err(Fail::Status(status)) if status == code(CLEARING) => {}
                other => return other,
            }
            if time::ticks_to_ns(time::now()) > end {
                return Err(Fail::Bad("CLEARING for good"));
            }
            self.sleep(RETRY_NS);
        }
    }

    fn owner(mut self) -> Result<(), &'static str> {
        let display = self.display()?;
        let opened = self.open_when_clear(&display).map_err(|f| {
            rt::println!("gpu-probe: OPEN: {f:?}");
            "OPEN"
        })?;
        if opened.screen != mode().screen() || !opened.screen.fits() {
            return Err("the screen is not the mode OPEN reported");
        }
        if opened.status != code(NO_INPUT) {
            return Err("a session of focus without a service of input");
        }
        // The owner can neither copy the buffer nor its session (no
        // DUPLICATE), only pass them on whole.
        if sys::handle_duplicate(&opened.buffer, Rights::MAP_READ).err()
            != Some(Error::AccessDenied)
            || sys::handle_duplicate(&opened.owner, Rights::SEND).err() != Some(Error::AccessDenied)
        {
            return Err("the owner could duplicate its buffer or its session");
        }
        rt::println!("gpu-probe: the owner's handles cannot be duplicated");
        let points = self.map(&opened)?;
        if points.iter().any(|&p| p != 0) {
            return Err("the buffer of a new screen is not zero");
        }
        rt::println!(
            "gpu-probe: screen {}x{}, stride {}, a cleared buffer",
            width(),
            height(),
            mode().stride()
        );
        for y in 0..height() {
            for x in 0..width() {
                points[(y * width() + x) as usize] = pattern(x, y);
            }
        }
        flush(&opened.owner, mode().rect()).map_err(|_| "FLUSH of the screen")?;
        rt::println!(
            "gpu-probe: pattern crc {:08x}",
            screen_crc(&points[..(width() * height()) as usize])
        );
        self.sleep(SNAPSHOT_NS);
        // A rectangle inside, in another colour, alone to the device: the
        // points around it keep the pattern on the screen.
        let inside = Rect {
            x: 100,
            y: 50,
            w: 200,
            h: 100,
        };
        for y in inside.y..inside.y + inside.h {
            for x in inside.x..inside.x + inside.w {
                points[(y * width() + x) as usize] = 0x00FF_8000;
            }
        }
        flush(&opened.owner, inside).map_err(|_| "FLUSH of a rectangle")?;
        rt::println!(
            "gpu-probe: partial crc {:08x}",
            screen_crc(&points[..(width() * height()) as usize])
        );
        self.sleep(SNAPSHOT_NS);
        for numbers in [
            [width(), 0, 1, 1],
            [0, height(), 1, 1],
            [0, 0, 0, 1],
            [0, 0, 1, 0],
            [1, 0, width(), 1],
            [0, 1, 1, height()],
            [u32::MAX, 0, 2, 1],
            [2, 0, u32::MAX, 1],
            [0, u32::MAX, 1, 2],
            [0, 2, 1, u32::MAX],
        ] {
            if flush_raw(&opened.owner, numbers) != Err(Fail::Status(code(INVALID))) {
                return Err("a rectangle outside the screen was not refused");
            }
        }
        rt::println!("gpu-probe: rectangles outside the screen are INVALID");
        // A second owner: from the owner's own Display session and from a
        // clone of it.
        let clone = rt::service::clone_session(&display, &Method::Clone.header().bytes())
            .map_err(|_| "CLONE")?;
        for session in [&display, &clone] {
            if open(session).err() != Some(Fail::Status(code(BUSY))) {
                return Err("a second OPEN was not BUSY");
            }
        }
        rt::println!("gpu-probe: a second OPEN is BUSY");
        // A session may call only its own methods.
        let not_allowed = Fail::Status(code(NOT_ALLOWED));
        if open(&opened.owner).err() != Some(Fail::Status(code(NOT_ALLOWED)))
            || flush(&display, mode().rect()) != Err(Fail::Status(code(NOT_ALLOWED)))
            || plain(&display, Method::Close) != Err(not_allowed)
            || plain(&opened.owner, Method::Clone).is_ok()
        {
            return Err("a method of the other kind of session was not refused");
        }
        rt::println!("gpu-probe: a session calls its own methods only");
        let (pool_at, cursor_at) = self.sources(&display, &opened.owner)?;
        self.layers(
            &opened.owner,
            &display,
            &points[..(width() * height()) as usize],
            (pool_at, cursor_at),
        )?;
        // The process ends with the screen: its end returns it.
        rt::println!("gpu-probe: the owner ends with the screen");
        Ok(())
    }

    /// PIPELINES and SOURCE of the owner: the records of the display, a
    /// pool and a cursor object of the right size, each once; the other
    /// sessions and the other kinds refused; LAYERS refused a pool or a
    /// cursor source that SOURCE has not given.
    fn sources(
        &mut self,
        display: &Handle<Channel>,
        owner: &Handle<Channel>,
    ) -> Result<(usize, usize), &'static str> {
        let mut at = [0; 2];
        if pipelines(owner).map_err(|_| "PIPELINES")? != Pipelines::virtio(&mode()) {
            return Err("PIPELINES did not give the records of the display");
        }
        if pipelines(display) != Err(Fail::Status(code(NOT_ALLOWED)))
            || source(display, SOURCE_KIND_POOL).err() != Some(Fail::Status(code(NOT_ALLOWED)))
        {
            return Err("PIPELINES or SOURCE of a Display session was not refused");
        }
        for kind in [0, 3, u32::MAX] {
            if source(owner, kind).err() != Some(Fail::Status(code(INVALID))) {
                return Err("SOURCE of a kind that is none was not INVALID");
            }
        }
        // A source that SOURCE has not given the owner is not its to bind:
        // the pool and the cursor's picture are refused before SOURCE.
        let unbound_pool = LayerRow::primary(PIPELINE_PRIMARY, SOURCE_POOL, Some(mode().rect()));
        let unbound_cursor = LayerRow::cursor(PIPELINE_CURSOR, SOURCE_CURSOR, 1, 1, (0, 0));
        for row in [unbound_pool, unbound_cursor] {
            if Self::layers_call(owner, &[row]) != Err(Fail::Status(code(INVALID))) {
                return Err("LAYERS bound a source that SOURCE had not given");
            }
        }
        // The sizes of the objects: 256 pages for the pool, 4 for the
        // picture of the cursor; both are zero, and the owner may write
        // them; only the pool has a DUPLICATE to copy it with.
        for (n, (kind, info, bytes)) in [
            (SOURCE_KIND_POOL, SourceInfo::pool(&mode()), buffer_size()),
            (SOURCE_KIND_CURSOR, SourceInfo::CURSOR, 4 * 4096),
        ]
        .into_iter()
        .enumerate()
        {
            let (got, object) = source(owner, kind).map_err(|f| {
                rt::println!("gpu-probe: SOURCE {kind}: {f:?}");
                "SOURCE"
            })?;
            if got != info {
                return Err("SOURCE gave the wrong layout");
            }
            let size = sys::memory_info(&object)
                .map_err(|_| "the size of a source")?
                .size;
            if size != bytes || u64::from(got.stride) * u64::from(got.height) > size {
                return Err("a source's object is not the right size");
            }
            // The pool's copy has DUPLICATE (the compositor hands copies of
            // it to the windows of the first revision); the cursor's has not.
            let copy = sys::handle_duplicate(&object, Rights::MAP_READ);
            if kind == SOURCE_KIND_POOL {
                if copy.is_err() {
                    return Err("the owner could not duplicate the pool");
                }
                // The copy is closed at once: the references are the base
                // again before the owner's next call.
                drop(copy);
            } else if copy.err() != Some(Error::AccessDenied) {
                return Err("the owner could duplicate the cursor's picture");
            }
            let map_at = FB_AT + self.maps * FB_STEP;
            at[n] = map_at;
            self.maps += 1;
            sys::mem_map(self.process, &object, 0, bytes, map_at, Access::ReadWrite)
                .map_err(|_| "map a source")?;
            // SAFETY: the object was just mapped, read and write, at `map_at`
            // for `bytes` bytes; the probe is its only user, in one thread.
            let words =
                unsafe { core::slice::from_raw_parts_mut(map_at as *mut u32, bytes as usize / 4) };
            if words.iter().any(|&w| w != 0) {
                return Err("a source's object is not zero");
            }
            words[0] = 0x00DE_AD00;
            // Once for each kind while the owner has the screen.
            if source(owner, kind).err() != Some(Fail::Status(LIMIT)) {
                return Err("a second SOURCE of a kind was not LIMIT_REACHED");
            }
            // The owner keeps its copy: the object belongs to it until the
            // screen goes back.
            core::mem::forget(object);
        }
        rt::println!("gpu-probe: PIPELINES and SOURCE gave the records and the objects");
        Ok((at[0], at[1]))
    }

    /// Waits for the end of the frame the driver tells on the channel.
    fn frame_done(&self) -> Result<(), &'static str> {
        let end = time::ticks_to_ns(time::now()).saturating_add(FRAME_NS);
        loop {
            match self.waiter.receive_until(&self.channel, end) {
                Ok(rt::wait::Waited::Got(sys::Received::Notification {
                    label: FRAME_LABEL,
                    bits,
                    ..
                })) => {
                    if bits & FRAME_FAILED != 0 {
                        return Err("a frame failed");
                    }
                    if bits & FRAME_SHOWN != 0 {
                        return Ok(());
                    }
                }
                Ok(rt::wait::Waited::Got(_)) => {}
                _ => return Err("a frame did not end"),
            }
        }
    }

    /// LAYERS with `rows` through `session`; the status.
    fn layers_call(session: &Handle<Channel>, rows: &[LayerRow]) -> Result<(), Fail> {
        let mut w = Writer::new();
        Layers::new(rows)
            .and_then(|l| l.write(&mut w))
            .map_err(Fail::Status)?;
        match call(session, w.as_bytes())? {
            (Status::Ok, _) => Ok(()),
            (status, _) => Err(Fail::Status(status)),
        }
    }

    /// LAYERS: the rows the service refuses; a pattern in the pool shown
    /// (source 2) and the target back (source 1), a screenshot of each;
    /// the cursor bound and moved. `target` is the points of the target
    /// as drawn, `maps` where the pool and the cursor's picture are mapped.
    fn layers(
        &mut self,
        owner: &Handle<Channel>,
        display: &Handle<Channel>,
        target: &[u32],
        maps: (usize, usize),
    ) -> Result<(), &'static str> {
        let pool = |source| LayerRow::primary(PIPELINE_PRIMARY, source, Some(mode().rect()));
        let invalid = Err(Fail::Status(code(INVALID)));
        if Self::layers_call(display, &[pool(SOURCE_POOL)]) != Err(Fail::Status(code(NOT_ALLOWED)))
        {
            return Err("LAYERS of a Display session was not refused");
        }
        // A frame needs the channel of its end.
        if Self::layers_call(owner, &[pool(SOURCE_POOL)]) != Err(Fail::Status(code(NOT_ALLOWED))) {
            return Err("LAYERS of a frame before SUBSCRIBE was not refused");
        }
        let frame = sys::handle_label(
            &self.channel,
            Rights::NOTIFY | Rights::TRANSFER,
            FRAME_LABEL,
            self.level,
        )
        .map_err(|_| "a handle for the frames")?;
        let subscribed =
            sys::send_handles(owner, &Method::Subscribe.header().bytes(), [frame.erase()])
                .map_err(|_| "SUBSCRIBE")?;
        let mut buffer = [0; MESSAGE_MAX];
        if subscribed.bytes(&mut buffer).get(..4) != Some(&[0, 0, 0, 0]) {
            return Err("SUBSCRIBE was refused");
        }
        // Rows that are not good change nothing.
        let off = LayerRow::off(PIPELINE_PRIMARY);
        if Self::layers_call(owner, &[pool(SOURCE_CURSOR)]) != invalid
            || Self::layers_call(owner, &[off]) != invalid
            || Self::layers_call(owner, &[pool(9)]) != invalid
        {
            return Err("a bad row of LAYERS was not INVALID");
        }
        // The pool shows a pattern of its own: the target's, mirrored.
        // SAFETY: `maps` are the addresses `sources` mapped, read and
        // write, of the pool (a megabyte) and the cursor's picture (16
        // KiB); the probe is their only user, in one thread.
        let (words, picture) = unsafe {
            (
                core::slice::from_raw_parts_mut(maps.0 as *mut u32, (width() * height()) as usize),
                core::slice::from_raw_parts_mut(maps.1 as *mut u32, 64 * 64),
            )
        };
        for y in 0..height() {
            for x in 0..width() {
                words[(y * width() + x) as usize] = pattern(width() - 1 - x, y);
            }
        }
        Self::layers_call(owner, &[pool(SOURCE_POOL)]).map_err(|_| "LAYERS of the pool")?;
        self.frame_done()?;
        rt::println!("gpu-probe: pool crc {:08x}", screen_crc(words));
        self.sleep(SNAPSHOT_NS);
        // Back to the target, which shows what it held: its CRC is the
        // partial frame's. The area that changed does not matter to a switch.
        Self::layers_call(
            owner,
            &[LayerRow::primary(PIPELINE_PRIMARY, SOURCE_TARGET, None)],
        )
        .map_err(|_| "LAYERS of the target")?;
        self.frame_done()?;
        rt::println!("gpu-probe: target crc {:08x}", screen_crc(target));
        self.sleep(SNAPSHOT_NS);
        // The cursor: a picture, bound at a place, then three moves.
        for y in 0..19 {
            for x in 0..12 {
                picture[y * 64 + x] = 0xFF00_FF00;
            }
        }
        let cursor = |x, y| LayerRow::cursor(PIPELINE_CURSOR, SOURCE_CURSOR, x, y, (0, 0));
        for (x, y) in [(10, 20), (30, 40), (50, 60), (70, 80)] {
            Self::layers_call(owner, &[cursor(x, y)]).map_err(|_| "LAYERS of the cursor")?;
            self.sleep(MOVE_PAUSE_NS);
        }
        // The two longest paths of the driver's interrupt, for the steps
        // under -icount: (a) a changed picture, whose transfer is in the
        // control queue, followed at once by a switch to the pool: the
        // interrupt that finishes the transfer sends the update and starts
        // the queued switch of three chains; (b) a switch back to the
        // target of three chains followed at once by a changed picture: the
        // interrupt that reaps the switch starts the cursor's transfer.
        let changed = |x, y| LayerRow {
            dw: 64,
            dh: 64,
            ..cursor(x, y)
        };
        Self::layers_call(owner, &[changed(90, 100)]).map_err(|_| "LAYERS of a changed picture")?;
        Self::layers_call(owner, &[pool(SOURCE_POOL)]).map_err(|_| "LAYERS of the pool again")?;
        self.frame_done()?;
        Self::layers_call(
            owner,
            &[LayerRow::primary(PIPELINE_PRIMARY, SOURCE_TARGET, None)],
        )
        .map_err(|_| "LAYERS of the target again")?;
        Self::layers_call(owner, &[changed(90, 100)]).map_err(|_| "LAYERS of a changed picture")?;
        self.frame_done()?;
        self.sleep(MOVE_PAUSE_NS);
        // A frame and a cursor row in one request take effect together.
        Self::layers_call(
            owner,
            &[
                LayerRow::primary(PIPELINE_PRIMARY, SOURCE_TARGET, None),
                cursor(90, 100),
            ],
        )
        .map_err(|_| "LAYERS of a frame and the cursor")?;
        self.frame_done()?;
        rt::println!("gpu-probe: LAYERS showed the pool and the target and moved the cursor");
        Ok(())
    }

    fn second(mut self) -> Result<(), &'static str> {
        let display = self.display()?;
        // Ask for the screen until it was BUSY (the first probe has it) and
        // is free again (the first probe ended). A screen got before it was
        // BUSY is given back.
        let end = time::ticks_to_ns(time::now()).saturating_add(WAIT_NS);
        let mut saw_busy = false;
        let opened = loop {
            match open(&display) {
                Ok(opened) if saw_busy => break opened,
                Ok(opened) => {
                    plain(&opened.owner, Method::Close).map_err(|_| "CLOSE of an early screen")?;
                }
                Err(Fail::Status(status)) if status == code(BUSY) => saw_busy = true,
                Err(Fail::Status(status)) if status == code(CLEARING) => {}
                Err(_) => return Err("OPEN"),
            }
            if time::ticks_to_ns(time::now()) > end {
                return Err("the screen never came free");
            }
            self.sleep(RETRY_NS);
        };
        let points = self.map(&opened)?;
        if points.iter().any(|&p| p != 0) {
            return Err("the buffer of the owner that ended was not cleared");
        }
        rt::println!("gpu-probe: the screen came back cleared when its owner ended");
        for (i, p) in points
            .iter_mut()
            .enumerate()
            .take((width() * height()) as usize)
        {
            *p = 0x00DE_AD00 | (i as u32 & 0xFF);
        }
        flush(&opened.owner, mode().rect()).map_err(|_| "FLUSH")?;
        self.sleep(SNAPSHOT_NS / 5);
        // CLOSE returns the screen. The service runs above the probe and
        // the device answers within the doorbell, so the way back (the
        // scanout off, 64 portions of clearing) is over before the probe
        // runs again, and its OPEN finds the screen free; an OPEN that came
        // earlier would be told CLEARING (the machine's tests on the host
        // have it). The buffer is all zero in either case.
        // The former owner keeps its handle and its mapping of the buffer:
        // the driver clears it all the same, and says BUSY to an OPEN until
        // the last reference of the former owner is gone.
        let (first, former) = (opened.owner, opened.buffer);
        plain(&first, Method::Close).map_err(|_| "CLOSE")?;
        if flush(&first, mode().rect()) != Err(Fail::Status(code(REVOKED))) {
            return Err("FLUSH after CLOSE was not REVOKED");
        }
        let end = time::ticks_to_ns(time::now()).saturating_add(WAIT_NS);
        // The service writes the zeros: read them from the mapping each time.
        // SAFETY: each index is inside the mapped buffer.
        while (0..points.len())
            .any(|i| unsafe { core::ptr::read_volatile(&raw const points[i]) } != 0)
        {
            if time::ticks_to_ns(time::now()) > end {
                return Err("CLOSE did not clear the buffer");
            }
            self.sleep(RETRY_NS);
        }
        rt::println!("gpu-probe: CLOSE returned the screen, a cleared buffer, FLUSH REVOKED");
        if open(&display).err() != Some(Fail::Status(code(BUSY))) {
            return Err("OPEN with the former owner's buffer kept was not BUSY");
        }
        // SAFETY: the probe uses `points` no more.
        unsafe {
            sys::mem_unmap(
                self.process,
                FB_AT + (self.maps - 1) * FB_STEP,
                buffer_size(),
            )
        }
        .map_err(|_| "unmap the former buffer")?;
        drop(former);
        let again = self
            .open_when_clear(&display)
            .map_err(|_| "OPEN after CLOSE")?;
        rt::println!("gpu-probe: OPEN is BUSY while a former owner keeps its buffer");
        flush(&again.owner, mode().rect()).map_err(|_| "FLUSH of the new owner")?;
        // Kill the service: it never replies, and the channel's end is the
        // answer. The owner's session leads nowhere now.
        let crashed = sys::send(&display, &Method::Crash.header().bytes());
        if crashed.is_ok() {
            return Err("CRASH was answered");
        }
        if flush(&again.owner, mode().rect()) != Err(Fail::Kernel(Error::PeerClosed)) {
            return Err("FLUSH after the service ended was not refused by the channel");
        }
        rt::println!("gpu-probe: FLUSH after the service ended is PEER_CLOSED");
        // A session from init leads to the new instance, which opens the
        // screen with a cleared buffer.
        let end = time::ticks_to_ns(time::now()).saturating_add(WAIT_NS);
        let display = loop {
            if let Ok(session) = rt::service::connect(self.parent, "gpu") {
                break session;
            }
            if time::ticks_to_ns(time::now()) > end {
                return Err("no session with the new instance");
            }
            self.sleep(RETRY_NS * 10);
        };
        let reopened = self
            .open_when_clear(&display)
            .map_err(|_| "OPEN after the restart")?;
        let points = self.map(&reopened)?;
        if points.iter().any(|&p| p != 0) {
            return Err("the buffer of the new instance is not zero");
        }
        flush(&reopened.owner, mode().rect()).map_err(|_| "FLUSH after the restart")?;
        rt::println!("gpu-probe: a new session after the restart opened the screen");
        Ok(())
    }
}
