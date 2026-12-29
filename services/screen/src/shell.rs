// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The shell's side of the service (stafeto#1620 step 4), for a record whose arguments say
//! `shell`: the master of the screen's terminal in the terminal service, whose other side a
//! shell opens (`/dev/pts/8`), and the focus of the input service, whose keys go to the master
//! as the bytes of a terminal (lib/keymap).
//!
//! The master is read while there is room for its bytes, so a program that writes to the
//! terminal goes at the pace of the parser; the picture follows on its own clock. Every call here ends at once: a read with nothing to
//! give is a long operation the terminal service tells of, and a write it has no room for is
//! taken back and its bytes are dropped.

use abi::{MESSAGE_MAX, Rights};
use core::mem::ManuallyDrop;
use keymap::Keymap;
use proto_input::{LOST, Method as Input, read_events, write_read};
use proto_tty::{Cancel, Method, Open, Read, SetWinsize, Winsize, Write};
use proto_wire::{Status, Writer, long};
use rt::handle::{Any, Channel};
use rt::{Handle, sys};
use screen::Pending;

/// The labels of the handles of the service's channel the two services tell by.
pub const TTY_LABEL: u64 = 2;
const INPUT_LABEL: u64 = 3;

/// The keymap counts in milliseconds.
const NS_IN_MS: u64 = 1_000_000;

/// The bytes typed and not yet taken by the terminal.
const TYPED: usize = 256;

/// The most reads of the master in one step.
const READS: usize = 16;

/// The pause between two requests for a missing service.
const RETRY_NS: u64 = 1_000_000_000;

/// The bytes of answers to the program's questions that wait for the terminal: a room apart
/// from the typed keys', so that questions never keep a key out.
const ANSWERS: usize = 64;

/// The events of one READ of the focus.
const EVENTS: u32 = 64;

/// The master: the session, the description and the read that waits.
struct Master {
    session: Handle<Channel>,
    description: u32,
    read: Option<u64>,
}

pub struct Shell {
    level: u8,
    cols: u16,
    rows: u16,
    parent: ManuallyDrop<Handle<Channel>>,
    tty: Option<Handle<Channel>>,
    master: Option<Master>,
    /// The session init gave with the input service: the focus ends with it.
    input: Option<Handle<Channel>>,
    focus: Option<Handle<Channel>>,
    keys: Keymap,
    typed: [u8; TYPED],
    held: usize,
    answers: [u8; ANSWERS],
    asked: usize,
    /// The earliest time of the next request for a missing service.
    next: u64,
    /// The terminal has said something: the log stays off the screen from here on.
    spoke: bool,
    /// The terminal went and the screen is not restored yet.
    lost: bool,
}

/// A request to the terminal service and its reply in `buffer`.
fn call<'a>(
    session: &Handle<Channel>,
    request: &[u8],
    notify: Option<Handle<Channel>>,
    buffer: &'a mut [u8; MESSAGE_MAX],
) -> Result<&'a [u8], Status> {
    let reply = match notify {
        None => sys::send(session, request)?,
        Some(handle) => {
            sys::send_handles(session, request, [handle.erase()]).map_err(|r| r.error)?
        }
    };
    Ok(reply.bytes(buffer))
}

/// The value of a reply of status and one word.
fn word(reply: &[u8]) -> Result<u32, Status> {
    let status = reply.get(..4).ok_or(Status::BadSize)?;
    match Status::from_code(u32::from_le_bytes(status.try_into().expect("4 bytes"))) {
        Status::Ok => Ok(reply
            .get(4..8)
            .map_or(0, |w| u32::from_le_bytes(w.try_into().expect("4 bytes")))),
        status => Err(status),
    }
}

impl Shell {
    pub fn new(
        parent: ManuallyDrop<Handle<Channel>>,
        level: u8,
        cols: usize,
        rows: usize,
    ) -> Shell {
        Shell {
            level,
            cols: cols as u16,
            rows: rows as u16,
            parent,
            tty: None,
            master: None,
            input: None,
            focus: None,
            keys: Keymap::default(),
            typed: [0; TYPED],
            held: 0,
            answers: [0; ANSWERS],
            asked: 0,
            next: 0,
            spoke: false,
            lost: false,
        }
    }

    /// The terminal and the keys, as far as they are there: a missing service is asked for once
    /// a second. A connect to one that has not registered yet is answered when it has, and the
    /// picture waits meanwhile.
    pub fn start(&mut self, channel: &Handle<Channel>, now: u64) {
        if (self.master.is_some() && self.focus.is_some()) || now < self.next {
            return;
        }
        self.next = now + RETRY_NS;
        // The master holds the session it was opened on.
        if self.master.is_none() && self.tty.is_none() {
            self.tty = rt::service::connect(&self.parent, "tty").ok();
        }
        if self.master.is_none() {
            self.master = self.open().ok();
        }
        if self.focus.is_none() {
            self.focus = self.grant(channel);
        }
    }

    fn open(&mut self) -> Result<Master, Status> {
        // A failure on the way drops the session, and with it a master already opened.
        let session = self.tty.take().ok_or(Status::BadSize)?;
        let mut buffer = [0; MESSAGE_MAX];
        let mut w = Writer::new();
        Open {
            kind: proto_tty::OPEN_MASTER,
            flags: 2,
            number: 0,
        }
        .write(&mut w)?;
        let description = word(call(&session, w.as_bytes(), None, &mut buffer)?)?;
        let mut w = Writer::new();
        proto_tty::description(Method::Lock, description, Some(0), &mut w)?;
        word(call(&session, w.as_bytes(), None, &mut buffer)?)?;
        if !cfg!(feature = "break-screen-winsize") {
            let mut w = Writer::new();
            SetWinsize {
                description,
                blocked: 0,
                size: Winsize {
                    row: self.rows,
                    column: self.cols,
                    xpixel: 0,
                    ypixel: 0,
                },
            }
            .write(&mut w)?;
            word(call(&session, w.as_bytes(), None, &mut buffer)?)?;
        }
        Ok(Master {
            session,
            description,
            read: None,
        })
    }

    /// GRANT of the focus, with a handle the input service tells of new events by.
    fn grant(&mut self, channel: &Handle<Channel>) -> Option<Handle<Channel>> {
        if self.input.is_none() {
            self.input = rt::service::connect(&self.parent, "input").ok();
        }
        let input = self.input.as_ref()?;
        let tell = sys::handle_label(
            channel,
            Rights::NOTIFY | Rights::TRANSFER,
            INPUT_LABEL,
            self.level,
        )
        .ok()?;
        let mut reply =
            sys::send_handles(input, &Input::Grant.header().bytes(), [tell.erase()]).ok()?;
        let mut buffer = [0; MESSAGE_MAX];
        word(reply.bytes(&mut buffer)).ok()?;
        let focus = reply.handles.take::<Any>(0).ok()?;
        Some(Handle::from_raw(focus.into_raw()))
    }

    /// The keys pressed since the last step, and the repeat of a held one.
    /// `application`: the program on the terminal asked for the application cursor keys.
    pub fn read_keys(&mut self, now: u64, application: bool) {
        let now = now / NS_IN_MS;
        self.keys.set_application_cursor(application);
        let mut lost = false;
        if let Some(focus) = &self.focus {
            let mut w = Writer::new();
            let mut buffer = [0; MESSAGE_MAX];
            let sent = write_read(EVENTS, &mut w)
                .ok()
                .map(|()| sys::send(focus, w.as_bytes()));
            // A send that fails: the input service is gone.
            lost = matches!(sent, Some(Err(_)));
            if let Some(Ok(reply)) = sent {
                let (keys, typed, held) = (&mut self.keys, &mut self.typed, &mut self.held);
                // With no terminal the keys go nowhere: the next shell gets none typed for the last.
                let there = self.master.is_some();
                let flags = read_events(reply.bytes(&mut buffer), |event| {
                    let bytes = keys.event(event, now);
                    if there {
                        push(typed, held, bytes.as_slice());
                    }
                });
                if flags.is_ok_and(|flags| flags & LOST != 0) {
                    keys.release_all();
                }
                // A focus that ended (the input service started again) is asked for anew.
                lost = flags.is_err();
            }
        }
        if lost {
            self.focus = None;
            self.input = None;
            self.keys.release_all();
        }
        let bytes = self.keys.repeat(now);
        if self.master.is_some() {
            push(&mut self.typed, &mut self.held, bytes.as_slice());
        }
    }

    /// An answer of the terminal to a question the program on it asked: it goes to the
    /// program as typed bytes. One that does not fit is dropped, and so is an answer to a
    /// question in the log, which has nobody to hear it.
    pub fn answer(&mut self, bytes: &[u8]) {
        if self.spoke {
            push(&mut self.answers, &mut self.asked, bytes);
        }
    }

    pub fn spoke(&self) -> bool {
        self.spoke
    }

    /// Whether an answer waits to be written, which the next step does at once.
    pub fn answering(&self) -> bool {
        self.asked > 0
    }

    /// The time of the next repeat of a held key.
    pub fn next_repeat(&self) -> Option<u64> {
        self.keys.deadline().map(|at| at.saturating_mul(NS_IN_MS))
    }

    /// Gives the terminal the keys typed, then the answers. What it takes none of is dropped:
    /// its input queue is full of bytes nobody reads, and only the first byte offered to a
    /// full queue may still act (Ctrl-C), so the next key has to be the first.
    pub fn write_typed(&mut self) {
        let Some(master) = &self.master else {
            return;
        };
        let mut lost = false;
        if self.held > 0 {
            match write(master, &self.typed[..self.held]) {
                Written::Some(n) => {
                    self.typed.copy_within(n.min(self.held)..self.held, 0);
                    self.held -= n.min(self.held);
                }
                Written::Full => {
                    // The last key once more alone: a Ctrl-C behind keys the queue has no
                    // room for still acts.
                    if self.held > 1 {
                        let _ = write(master, &self.typed[self.held - 1..self.held]);
                    }
                    self.held = 0;
                }
                Written::Gone => lost = true,
            }
        }
        if !lost && self.held == 0 && self.asked > 0 {
            match write(master, &self.answers[..self.asked]) {
                Written::Some(n) => {
                    self.answers.copy_within(n.min(self.asked)..self.asked, 0);
                    self.asked -= n.min(self.asked);
                }
                Written::Full => self.asked = 0,
                Written::Gone => lost = true,
            }
        }
        if lost {
            self.drop_master();
        }
    }

    /// The master is gone with its service or its description: `start` opens a new one, and
    /// what was typed for the old one is dropped.
    fn drop_master(&mut self) {
        rt::println!("screen: the terminal is gone");
        self.master = None;
        self.held = 0;
        self.asked = 0;
        // With no terminal the log comes back to the screen.
        self.spoke = false;
        self.lost = true;
    }

    /// Whether the terminal went since the last look.
    pub fn take_lost(&mut self) -> bool {
        core::mem::take(&mut self.lost)
    }

    /// Takes what the terminal has to say into `pending`, while there is room, and returns
    /// whether it had any. Then more may follow and the caller looks again by its timer; a
    /// look that finds nothing arms the read, so the terminal tells of its next output.
    pub fn read_terminal(&mut self, channel: &Handle<Channel>, pending: &mut Pending) -> bool {
        let level = self.level;
        let Some(master) = &mut self.master else {
            return false;
        };
        let mut lost = false;
        let mut got = false;
        for _ in 0..READS {
            if pending.room() < proto_tty::MAX_READ {
                return true;
            }
            let mut w = Writer::new();
            let request = Read {
                key: master.read,
                terminal: master.description,
                blocked: 0,
                count: proto_tty::MAX_READ as u32,
            };
            let notify = match master.read {
                None => None,
                Some(_) => match sys::handle_label(
                    channel,
                    Rights::NOTIFY | Rights::TRANSFER,
                    TTY_LABEL,
                    level,
                ) {
                    Ok(handle) => Some(handle),
                    Err(_) => return got,
                },
            };
            if request.write_side(&mut w, true).is_err() {
                return got;
            }
            let mut buffer = [0; MESSAGE_MAX];
            let Ok(reply) = call(&master.session, w.as_bytes(), notify, &mut buffer) else {
                lost = true;
                break;
            };
            match long::Reply::read(reply) {
                Ok(long::Reply::Ready(bytes)) => {
                    master.read = None;
                    if bytes.is_empty() {
                        // No shell has the terminal open: ask at a later step.
                        return got;
                    }
                    self.spoke = true;
                    got = true;
                    // For the measure of the picture's cost: a reader with no screen.
                    if !cfg!(feature = "probe-discard") {
                        pending.push_terminal(bytes);
                    }
                }
                // With nothing read the next round arms the read with a handle to be told by.
                Ok(long::Reply::Wait(key)) => {
                    master.read = Some(key);
                    if got {
                        return got;
                    }
                }
                Err(status) => {
                    lost = gone(status);
                    break;
                }
                _ => return got,
            }
        }
        if lost {
            self.drop_master();
        }
        got
    }
}

/// What the terminal did with bytes offered to it.
enum Written {
    Some(usize),
    /// It took none.
    Full,
    /// The master is no more.
    Gone,
}

fn write(master: &Master, bytes: &[u8]) -> Written {
    let mut w = Writer::new();
    let request = Write {
        key: None,
        terminal: master.description,
        blocked: 0,
        bytes,
    };
    let mut buffer = [0; MESSAGE_MAX];
    if request.write_side(&mut w, true).is_err() {
        return Written::Full;
    }
    let Ok(reply) = call(&master.session, w.as_bytes(), None, &mut buffer) else {
        return Written::Gone;
    };
    match long::Reply::read(reply) {
        Ok(long::Reply::Ready(count)) => {
            Written::Some(count.try_into().map_or(0, u32::from_le_bytes) as usize)
        }
        // No room: the wait is taken back.
        Ok(long::Reply::Wait(key)) => {
            let mut w = Writer::new();
            let cancel = Cancel {
                key,
                terminal: master.description,
            };
            if cancel.write(Method::MasterWriteCancel, &mut w).is_ok() {
                let _ = call(&master.session, w.as_bytes(), None, &mut buffer);
            }
            Written::Full
        }
        Ok(_) => Written::Full,
        Err(status) if gone(status) => Written::Gone,
        Err(_) => Written::Full,
    }
}

/// Whether a status says that the description is no more. IO_ERROR is the master whose other
/// side no shell has open, which passes.
fn gone(status: Status) -> bool {
    status.code() == proto_tty::BAD_DESCRIPTION
}

fn push(typed: &mut [u8], held: &mut usize, bytes: &[u8]) {
    // A key that does not fit whole is left out.
    if let Some(room) = typed.get_mut(*held..*held + bytes.len()) {
        room.copy_from_slice(bytes);
        *held += bytes.len();
    }
}
