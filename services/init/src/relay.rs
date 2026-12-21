// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The hand-off of span batches from `traced` to `cwrelay` (`proto_init::relay`): one channel and
//! one 64 KiB buffer that init makes when the first of the two records starts and gives each of
//! them. `traced` gets a copy of the channel with SEND and the buffer mapped for writing, `cwrelay`
//! the only copy with RECEIVE and the buffer mapped read-only. Init keeps no handle with RECEIVE
//! once `cwrelay` has its copy, so a `traced` that sends after `cwrelay` ended gets PEER_CLOSED.
//! A table that has only one of the two gives nothing.

use abi::{Access, Error, Rights};
use core::cell::UnsafeCell;
use init::table::Record;
use proto_init::relay;
use rt::handle::{Channel, Memory, Process};
use rt::loader;
use rt::startup::Giver;
use rt::{Handle, sys};

/// The channel's slot priority: that of a request from `traced` (level 2).
const SLOT: u8 = 2;

struct Objects {
    /// The copy with SEND that each `traced` instance gets a copy of.
    sender: Option<Handle<Channel>>,
    /// The handle with RECEIVE, kept until `cwrelay` takes its copy.
    receiver: Option<Handle<Channel>>,
    buffer: Option<Handle<Memory>>,
}

struct Cell(UnsafeCell<Objects>);

// SAFETY: init's main thread alone makes and gives the objects (`serve.rs`, `posix_instance`).
unsafe impl Sync for Cell {}

static OBJECTS: Cell = Cell(UnsafeCell::new(Objects {
    sender: None,
    receiver: None,
    buffer: None,
}));

fn objects() -> Result<&'static mut Objects, Error> {
    // SAFETY: see `Cell`.
    let o = unsafe { &mut *OBJECTS.0.get() };
    if o.buffer.is_none() {
        let channel = sys::channel_create(SLOT)?;
        o.sender = Some(sys::handle_duplicate(
            &channel,
            Rights::SEND | Rights::DUPLICATE | Rights::TRANSFER,
        )?);
        o.receiver = Some(channel);
        o.buffer = Some(sys::mem_create(relay::BATCH_MAX as u64)?);
    }
    Ok(o)
}

/// Gives the instance of `record` its end of the hand-off, if it has one: the channel under
/// `relay::CHANNEL` in `giver` and the buffer mapped in `process`.
pub fn give(record: &Record, process: &Handle<Process>, giver: &mut Giver) -> Result<(), Error> {
    if !init::table::gives_relay(record) {
        return Ok(());
    }
    let o = objects()?;
    let buffer = o.buffer.as_ref().ok_or(Error::BadState)?;
    let receiving = record.name == "cwrelay";
    let access = if receiving && !cfg!(feature = "break-relay-write") {
        Access::Read
    } else {
        Access::ReadWrite
    };
    loader::map_narrowed(
        process,
        buffer,
        0,
        relay::BATCH_MAX as u64,
        relay::BUFFER_AT,
        access,
    )?;
    if receiving {
        // SAFETY: this asks for access the mapping must refuse, before the program runs.
        if unsafe {
            sys::mem_protect(
                process,
                relay::BUFFER_AT,
                relay::BATCH_MAX as u64,
                Access::ReadWrite,
            )
        } != Err(Error::AccessDenied)
        {
            rt::println!("init: the buffer of cwrelay is writable; the program does not start");
            return Err(Error::AccessDenied);
        }
        // The only handle with RECEIVE leaves init with this copy.
        let receiver = o.receiver.take().ok_or(Error::BadState)?;
        let copy = sys::handle_duplicate(&receiver, Rights::RECEIVE | Rights::TRANSFER)?;
        drop(receiver);
        let _ = giver.give(relay::CHANNEL, copy.erase());
    } else {
        let sender = o.sender.as_ref().ok_or(Error::BadState)?;
        let copy = sys::handle_duplicate(sender, Rights::SEND | Rights::TRANSFER)?;
        let _ = giver.give(relay::CHANNEL, copy.erase());
    }
    Ok(())
}

/// Drops init's handle with RECEIVE when the record `cwrelay` ended or did not start without
/// taking it (a refused buffer, an error before its start data, a broken record): no program
/// holds the end any more, so the sends of `traced` fail with PEER_CLOSED at once. A no-op once
/// the program has taken its copy.
pub fn release_receiver() {
    // SAFETY: see `Cell`.
    let o = unsafe { &mut *OBJECTS.0.get() };
    o.receiver = None;
}
