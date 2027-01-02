// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The reader of the reading build of the SD card driver (`sd-blk` with the feature
//! `read-only`), a client of init. It reads the first 64 MiB of the card, four requests of 16
//! KiB at a time, and the last whole 4 MiB of the card, far past them, and prints the SHA-256
//! of each 4 MiB, which another system that reads the card can compute with `dd` and
//! `sha256sum`. It ends the driver twice with reads in flight and reads that 4 MiB again. It
//! prints no byte of a sector. It sends a WRITE only to a
//! driver whose INFO says the disk is read only, and expects READ_ONLY. A disk smaller than
//! the 64 MiB is a partition of the card: a READ past its end is to be refused with RANGE.

#![no_std]
#![no_main]

use abi::{Access, MESSAGE_MAX, Rights, Source};
use core::fmt::Write as _;
use proto_blk::{BUFFER_SIZE, CELL_BYTES, CELLS, Info, Key, Method, SECTOR, SECTORS_MAX, code};
use proto_wire::{Status, Writer, long};
use rt::handle::{Any, Channel, Memory, Process, Resource};
use rt::wait::{Waited, Waiter};
use rt::{Handle, sys, time};
use sha2::{Digest, Sha256};

rt::entry!(main);

/// Where the probe maps its shared buffer.
const BUFFER_AT: usize = 0x10_4000_0000;
/// The sectors read in all, and in one checksum.
const TOTAL: u64 = 131_072;
const RANGE: u64 = 8_192;
/// The ranges during which the driver is ended.
const ENDS_AT: [u64; 2] = [3, 9];
const TRIES: usize = 500;
const PAUSE_NS: u64 = 20_000_000;
/// The longest the reader waits for the answer of one read.
const ANSWER_NS: u64 = 15_000_000_000;

type Fail = &'static str;

fn main(_: u64) -> u64 {
    let Ok(mut start) = rt::startup() else {
        return 1;
    };
    if let Ok(console) = start.take::<Resource>("console") {
        rt::console::set(console);
    }
    let level = sys::thread_info(&start.thread).map_or(1, |info| info.base);
    let Ok(channel) = sys::channel_create(level) else {
        return 1;
    };
    let mut probe = Probe {
        parent: &start.parent,
        process: &start.process,
        channel,
        level,
        service: None,
        object: None,
        hashed_ns: 0,
    };
    match probe.run() {
        Ok(()) => 0,
        Err(reason) => {
            rt::println!("sd-read: failed: {reason}");
            2
        }
    }
}

struct Probe<'a> {
    parent: &'a Handle<Channel>,
    process: &'a Handle<Process>,
    /// The probe's own channel, which the service notifies through a copy.
    channel: Handle<Channel>,
    level: u8,
    service: Option<Handle<Channel>>,
    /// The shared buffer's object, mapped at BUFFER_AT for the run.
    object: Option<Handle<Memory>>,
    /// The time spent in SHA-256, to tell it apart from the reading.
    hashed_ns: u64,
}

enum Got {
    Ready,
    Wait(u64),
    Armed,
}

/// The bytes of cell `cell` of the shared buffer.
fn cell(cell: usize, sectors: u32) -> &'static [u8] {
    // SAFETY: the buffer is mapped at BUFFER_AT for the run (`Probe::open`) before any cell is
    // used; the service writes a cell only while a read for it is in flight, and the probe
    // reads it after TAKE.
    unsafe {
        core::slice::from_raw_parts(
            (BUFFER_AT + cell * CELL_BYTES as usize) as *const u8,
            sectors as usize * SECTOR,
        )
    }
}

impl Probe<'_> {
    fn pause(&self) {
        let Ok(timer) = Waiter::new(&self.channel, 0, self.level) else {
            return;
        };
        let deadline = time::ticks_to_ns(time::now()).saturating_add(PAUSE_NS);
        while let Ok(Waited::Got(_)) = timer.receive_until(&self.channel, deadline) {}
    }

    fn service(&self) -> Result<&Handle<Channel>, Fail> {
        self.service.as_ref().ok_or("no session")
    }

    fn call(&self, request: &[u8], handle: Option<Handle<Any>>) -> Result<Got, Status> {
        let service = self.service.as_ref().ok_or(Status::BadSize)?;
        let reply = match handle {
            None => sys::send(service, request)?,
            Some(h) => sys::send_handles(service, request, [h]).map_err(|r| r.error)?,
        };
        let mut buffer = [0; MESSAGE_MAX];
        match long::Reply::read(reply.bytes(&mut buffer))? {
            long::Reply::Ready([]) => Ok(Got::Ready),
            long::Reply::Wait(key) => Ok(Got::Wait(key)),
            long::Reply::Armed => Ok(Got::Armed),
            _ => Err(Status::BadSize),
        }
    }

    /// A session, INFO, and the shared buffer when there is a disk. None when the driver has
    /// no disk to give: INFO is refused, or counts no sector.
    fn open(&mut self) -> Result<Option<Info>, Fail> {
        self.service = None;
        for _ in 0..TRIES {
            if let Ok(service) = rt::service::connect(self.parent, "datadisk") {
                self.service = Some(service);
                break;
            }
            self.pause();
        }
        let mut buffer = [0; MESSAGE_MAX];
        let reply = sys::send(self.service()?, &Method::Info.header().bytes())
            .map_err(|_| "INFO was not answered")?;
        let bytes = reply.bytes(&mut buffer);
        // A status other than 0: the driver refuses.
        if bytes.get(..4) != Some(&[0; 4]) {
            return Ok(None);
        }
        let info = Info::read(bytes).map_err(|_| "INFO reply")?;
        if info.sectors == 0 {
            return Ok(None);
        }
        if self.object.is_none() {
            let object = sys::mem_create(u64::from(BUFFER_SIZE)).map_err(|_| "mem_create")?;
            sys::mem_map(
                self.process,
                &object,
                0,
                u64::from(BUFFER_SIZE),
                BUFFER_AT,
                Access::ReadWrite,
            )
            .map_err(|_| "the buffer is not mapped")?;
            self.object = Some(object);
        }
        let object = self.object.as_ref().ok_or("no buffer")?;
        let copy = sys::handle_duplicate(
            object,
            Rights::MAP_READ | Rights::MAP_WRITE | Rights::TRANSFER,
        )
        .map_err(|_| "a copy of the buffer")?;
        let mut w = Writer::new();
        proto_blk::write_buffer(BUFFER_SIZE, &mut w).map_err(|_| "BUFFER request")?;
        let reply = sys::send_handles(self.service()?, w.as_bytes(), [copy.erase()])
            .map_err(|_| "BUFFER was not answered")?;
        if reply.bytes(&mut buffer).get(..4) != Some(&[0; 4]) {
            return Err("BUFFER refused");
        }
        Ok(Some(info))
    }

    fn start(&self, method: Method, cell: u32, count: u32, sector: u64) -> Result<u64, Status> {
        let mut w = Writer::new();
        method.header().write(&mut w)?;
        w.u32(cell)?;
        w.u32(count)?;
        w.u64(sector)?;
        match self.call(w.as_bytes(), None)? {
            Got::Wait(key) => Ok(key),
            _ => Err(Status::BadSize),
        }
    }

    /// TAKE of `key`, the read of `sector`, until the result is there.
    fn finish(&self, key: u64, sector: u64) -> Result<(), Status> {
        // What lies on the channel is of operations that ended (proto_blk, the handle of TAKE).
        while sys::try_receive(&self.channel).is_ok() {}
        let mut w = Writer::new();
        Key { key }.write(Method::Take, &mut w)?;
        let mut notify = Some(
            sys::handle_label(
                &self.channel,
                Rights::NOTIFY | Rights::TRANSFER,
                key,
                self.level,
            )?
            .erase(),
        );
        let timer = Waiter::new(&self.channel, 0, self.level)?;
        let deadline = time::ticks_to_ns(time::now()).saturating_add(ANSWER_NS);
        loop {
            match self.call(w.as_bytes(), notify.take())? {
                Got::Ready => return Ok(()),
                Got::Armed => {}
                Got::Wait(_) => return Err(Status::BadSize),
            }
            loop {
                match timer.receive_until(&self.channel, deadline)? {
                    Waited::Got(sys::Received::Notification {
                        source: Source::Session,
                        label,
                        bits,
                        ..
                    }) if label == key && bits & 1 != 0 => break,
                    Waited::Got(_) => {}
                    Waited::Expired => {
                        rt::println!("sd-read: no answer for sector {sector}");
                        return Err(Status::BadSize);
                    }
                }
            }
        }
    }

    /// Ends the driver with the reads of `keys` not yet taken, and takes up with the one init
    /// starts in its place.
    fn end_driver(&mut self) -> Result<(), Fail> {
        if sys::send(self.service()?, &Method::Crash.header().bytes()).is_ok() {
            return Err("CRASH answered");
        }
        rt::println!("sd-read: ended the driver with reads not yet taken");
        self.pause();
        if self.open()?.is_none() {
            return Err("no disk after the restart");
        }
        Ok(())
    }

    /// The checksum of `count` sectors from `first`; None when the driver was ended on the way.
    fn range(&mut self, first: u64, count: u64, end: bool) -> Result<Option<[u8; 32]>, Fail> {
        let mut sha = Sha256::new();
        let mut at = first;
        let mut batches = 0;
        while at < first + count {
            let mut batch = [(0u32, 0u64, 0u64); CELLS as usize];
            let mut n = 0;
            while n < batch.len() && at < first + count {
                let sectors = (first + count - at).min(u64::from(SECTORS_MAX)) as u32;
                let key = self
                    .start(Method::Read, n as u32, sectors, at)
                    .map_err(|_| "a READ was refused")?;
                batch[n] = (sectors, key, at);
                at += u64::from(sectors);
                n += 1;
            }
            batches += 1;
            if end && batches == 8 {
                self.end_driver()?;
                return Ok(None);
            }
            for (i, &(sectors, key, sector)) in batch[..n].iter().enumerate() {
                self.finish(key, sector).map_err(|_| "a READ failed")?;
                let began = time::ticks_to_ns(time::now());
                sha.update(cell(i, sectors));
                self.hashed_ns += time::ticks_to_ns(time::now()).saturating_sub(began);
            }
        }
        Ok(Some(sha.finalize().into()))
    }

    fn run(&mut self) -> Result<(), Fail> {
        let Some(info) = self.open()? else {
            rt::println!("sd-read: no disk, nothing to read");
            return Ok(());
        };
        if info.read_only() {
            let write = self.start(Method::Write, 0, 1, 0);
            if write != Err(code(proto_blk::READ_ONLY)) {
                return Err("a WRITE was not READ_ONLY");
            }
            rt::println!("sd-read: a WRITE is READ_ONLY");
        } else {
            return Err("this driver can write: nothing is read");
        }
        if info.sectors < TOTAL {
            for (sector, count) in [(info.sectors, 1), (info.sectors - 1, 2)] {
                if self.start(Method::Read, 0, count, sector) != Err(code(proto_blk::RANGE)) {
                    return Err("a READ past the end of the disk was not RANGE");
                }
            }
            rt::println!("sd-read: a READ past the end of the disk is RANGE");
        }
        let total = info.sectors.min(TOTAL);
        let mut ends = 0;
        let mut index = 0;
        let mut spent = 0;
        while index * RANGE < total {
            let first = index * RANGE;
            let count = (total - first).min(RANGE);
            let end = ends < ENDS_AT.len() && ENDS_AT[ends] == index;
            let began = time::ticks_to_ns(time::now());
            let hashed = self.hashed_ns;
            let Some(digest) = self.range(first, count, end)? else {
                // The attempt the end of the driver cut short is not counted.
                self.hashed_ns = hashed;
                ends += 1;
                continue;
            };
            spent += time::ticks_to_ns(time::now()).saturating_sub(began);
            tell(first, count, digest);
            index += 1;
        }
        let hashed = self.hashed_ns;
        // The last whole range of the card: a block address that lost its high bits shows here.
        let last = (info.sectors / RANGE).saturating_sub(1) * RANGE;
        if last >= total {
            let digest = self.range(last, RANGE, false)?.ok_or("no end was asked")?;
            tell(last, RANGE, digest);
        }
        rt::println!(
            "sd-read: done: {total} sectors, the driver ended {ends} times, {} ms for the first ranges and their checksums, {} ms of it in SHA-256",
            spent / 1_000_000,
            hashed / 1_000_000
        );
        Ok(())
    }
}

/// The line of the checksum of `count` sectors from `first`.
fn tell(first: u64, count: u64, digest: [u8; 32]) {
    let mut line = Hex::default();
    for byte in digest {
        let _ = write!(line, "{byte:02x}");
    }
    rt::println!(
        "sd-read: {count} sectors from {first}: sha256 {}",
        line.as_str()
    );
}

/// The text of a digest.
struct Hex {
    bytes: [u8; 64],
    len: usize,
}

impl Default for Hex {
    fn default() -> Hex {
        Hex {
            bytes: [0; 64],
            len: 0,
        }
    }
}

impl Hex {
    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len]).unwrap_or("")
    }
}

impl core::fmt::Write for Hex {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = self.len + s.len();
        self.bytes
            .get_mut(self.len..end)
            .ok_or(core::fmt::Error)?
            .copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}
