// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The protocol of init (spec 13.3, 13.4, 13.8, proto_wire): the numbers
//! of its methods, which never change once given, and their bodies.
//! Every number goes low byte first.
//!
//! The reply to any method may come late, or be LIMIT_REACHED with the request not run: init
//! takes 32 requests of a record at once and then 320 a second (services/init, `allowance`), and
//! a request past that waits for its turn. Then only PING and a request whose header init
//! refuses get the status they would get at once; the handles the request brought are closed. A
//! client that must have its request run sends it again.
//!
//! START: a program asks its parent for its start data through its start
//! channel (spec 13.3); the request is the header alone, and each START
//! gets the next reply until one with LAST. A reply that is not a refusal
//! (`StartReply`):
//!
//! | Bytes | Field |
//! |---|---|
//! | 0..4 | status 0 |
//! | 4..6 | flags: bit 0 LAST, the others 0 |
//! | 6..8 | length of the piece of arguments, at most START_PIECE_MAX |
//! | 8..72 | four names of 16 bytes: name i names handle i of the reply |
//! | 72.. | the piece of arguments |
//!
//! The reply is 72 bytes and its piece long. Names past the count of
//! handles that came are 16 zeros. A refusal is its status alone
//! (proto_wire::reply).
//!
//! The arguments of a service (`ServiceArgs`), which init puts into the
//! start data of each record of its table: bytes 0..8 the period of its
//! heartbeat in nanoseconds, 8..16 the deadline of its watchdog, 16..20 its
//! instance (0 for the first start of the record, one more for each
//! restart), 20..24 the phase of its first heartbeat in microseconds (`phase_us`; 0 for a client), then its own arguments, at most OWN_ARGS_MAX
//! bytes. A client has 0 in all of them.
//!
//! REGISTER: a service gives init its channel (spec 13.4); the request is
//! the header with one handle. The reply that is no refusal
//! (`RegisterReply`) has the layout of `StartReply` with LAST and no
//! arguments: the names of the windows and bindings of the record, the
//! windows first, each naming the handle in its place.
//!
//! CONNECT: a program asks init for a session with a service (spec 13.4);
//! the request (`Connect`) is the header and the name of the service, 16
//! bytes, 24 in all. The reply is its status alone, with one handle when
//! the status is 0.
//!
//! LIST: the records of init's table in pages, init itself first (spec
//! 13.4). The request (`ListRequest`):
//!
//! | Bytes | Field |
//! |---|---|
//! | 0..8 | header |
//! | 8..10 | the first record of the page |
//! | 10..16 | zero |
//!
//! The reply that is no refusal (`ListReply`): bytes 0..4 status 0, 4..6
//! the records in the reply, at most LIST_PAGE, 6..8 the records in all,
//! then the records, RECORD_LEN bytes each (`Record`):
//!
//! | Bytes | Field |
//! |---|---|
//! | 0..16 | name |
//! | 16 | state (`State`) |
//! | 17 | priority |
//! | 18 | ceiling |
//! | 19 | kind: 0 service, 1 client |
//! | 20 | failures in the last 60 s |
//! | 21..24 | zero |
//! | 24..28 | restarts in all |
//! | 28..32 | live handles |
//! | 32..36 | retired handles |
//! | 36..40 | room for handles |
//! | 40..44 | quota in pages |
//! | 44..48 | pages used |
//!
//! A record with no instance that lives has 0 in its handles and pages.
//!
//! STATS: what init and the kernel do (spec 13.4); the request is the
//! header alone. The reply that is no refusal (`Stats`), 104 bytes:
//!
//! | Bytes | Field |
//! |---|---|
//! | 0..4 | status 0 |
//! | 4..8 | zero |
//! | 8..80 | the nine words of KERNEL_STATS, x1 to x9 |
//! | 80 | the work of init's worker thread: 0 none, 1 load, 2 teardown, 3 kill, 4 show the kernel log (`Work`) |
//! | 81 | the record it works for, its number in LIST (its place in init's table plus 1); 0 with no work |
//! | 82 | the worker's base priority |
//! | 83 | the worker's effective priority |
//! | 84 | the worker's state (THREAD_STATE x1) |
//! | 85 | the jobs that wait for the worker |
//! | 86 | 1 once the worker took its work from init, 0 before and with no work |
//! | 87 | zero |
//! | 88..96 | free pages of init's quota |
//! | 96..104 | labels init gave |
//!
//! HEARTBEAT: a service tells init that it lives (spec 13.4); PING: a round
//! trip to init, for bench (spec 13.6). The request of each is the header
//! alone. A HEARTBEAT may also bring one handle, to the thread that sends it
//! (`rt::service::name_beating_thread`, until init has answered one that
//! did): init's line of a silent service then reads that thread. The reply to
//! PING is its status alone. The reply to HEARTBEAT that
//! is no refusal (`heartbeat_reply`) is its status 0 and the counter of the
//! clock at the moment init answered, 12 bytes:
//!
//! | Bytes | Field |
//! |---|---|
//! | 0..4 | status 0 |
//! | 4..12 | the counter (`time::now()`) when init answered |
//!
//! The service divides its wait for the answer there: what passed until the
//! counter is the wait for init (the exchange, init's longest step, the
//! queue of other services' HEARTBEATs), and what passed from it until the
//! service ran again is the preemption by levels above the service. A
//! refusal is its status alone, and a client of this protocol that finds
//! no counter takes the whole wait for the first part.
//!
//! ADOPT and ADOPTED come only from the POSIX process service (spec 2,
//! section 3.1), which creates and loads every POSIX process itself: the
//! service asks init for the next POSIX record of init's table to start,
//! and init holds the request until there is one; init never asks the
//! service anything. ADOPT: the header alone; the reply (`Adoption`) its
//! status (8 bytes, proto_wire::reply), the ticket of the instance, the
//! record's quota, room for handles, ceiling, priority, root, program and
//! `free`,
//! and two handles: the instance's start channel (a copy of init's channel
//! with SEND, TRANSFER and the ticket as its label), which the process
//! gets as its entry 0, and its witness (a copy with TRANSFER alone and a
//! label of its own), which the service closes once the process ended, so
//! that its CLIENT_GONE tells init of the end. ADOPTED: the header, the ticket u64 and the
//! service's status u32 (0, or why it made no process), and with status 0
//! three handles: the session of the record, the process (MANAGE,
//! DUPLICATE, TRANSFER) and its first thread (MANAGE, DUPLICATE, TRANSFER), and a
//! fourth, the record's identity session (SEND, TRANSFER, DUPLICATE),
//! which init gives the process in its start data under `posix`,
//! `process`, `thread` and `posix-id`; the reply is its status alone. Init keeps a copy of the
//! process with no rights and reads its end once the last copy of the
//! witness closed. Once init answered 0, the service starts the thread; on
//! any other answer it kills the process.
//!
//! READY: a service tells init that it finished its own start and answers
//! with all it has (spec 5, section 4): the header alone, and the reply its
//! status alone. Init starts the records that wait for the service
//! (`Record::waits`) once each service they name sent READY. BAD_STATE for a
//! record that is no service or whose instance has not registered; a second
//! READY of the instance changes nothing. A service sends it when it is
//! ready, once (`rt::service::ready`).
//!
//! REPLACED, also from the process service alone, once the record of a
//! process init started made an exec: the header, the ticket u64 of the
//! record's instance and one handle, the new process (DUPLICATE, TRANSFER).
//! Init keeps a copy of it with no rights in place of the old one, so that
//! the end it reports is the new process's; the reply is its status.
//! INVALID_ARGS for a ticket no running instance has. The service lets the
//! new image run only after the answer.
//!
//! BUDGET, from the process service alone (the time budgets of POSIX threads
//! under SCHED_SPORADIC, spec 8): the header, an operation u32 and its fields,
//! each message with a `flags` word and a reserved word that are zero
//! (INVALID_ARGS for any other). Init makes each budget and gives its one
//! handle to the service, which keeps it; init counts the shares by CPU. ASK
//! (`BudgetAsk`): a budget for a thread on `cpu`, replacing the budget
//! `replace` (0 for none) of the same CPU, whose share is counted out for the
//! check and stays counted until its RELEASE; the reply is status u32, zero
//! u32, the budget's number u32, zero u32 and one handle, the budget
//! (BUDGET_RIGHTS). RELEASE (`BudgetRelease`): the number u32, `flags` u32
//! and a reserved word; the service sends it only after it took the budget off
//! its thread; the reply is its status. SHARES (`BudgetSharesAsk`): the shares
//! of the CPUs from `first`, at most `count` (and `BUDGET_SHARES_MAX`) of them;
//! the reply is the status u32, a zero u32, `BudgetSharesHead` and `head.count`
//! entries of `BudgetShare` (the total POSIX threads may take of the CPU and
//! what they take now, in parts per million). The form holds up to 64
//! CPUs. Only the process service may ask (BAD_STATE for any
//! other caller); INVALID_ARGS for a body off the rules, LIMIT_REACHED
//! (`FULL_SHARE`) for a share that is gone, UnknownMethod (proto_wire) for a
//! number that is no operation, so that a later layer can probe for one. In
//! 0.5.0 init has no share to give and holds no list: ASK is LIMIT_REACHED,
//! RELEASE INVALID_ARGS, SHARES covers no CPU (`head.cpus` 0). The fingerprint
//! of the series hashes the version of this crate alone, so the tests of the
//! bodies below (size and round trip of every message) are the guard of the
//! wire format.
//!
//! SHUTDOWN (number 14, a method added to version 2: an old client never
//! calls it, and a new client gets UNKNOWN_METHOD from an old init): the
//! record named `power` or the process service asks init to stop the system
//! (`ShutdownAsk`).

#![cfg_attr(not(test), no_std)]

use abi::{KernelStats, MESSAGE_HANDLES, MESSAGE_MAX};
use proto_wire::{HEADER_LEN, Header, NAME_LEN, Name, Reader, Status, Writer};

/// SERIALS (number 15, a method added to version 2, built with `trace` or `timeline` of
/// init): the serials of the processes of init and of its records, as `proto_wire::serials` has
/// them (pairs: the serial the kernel gave and the name of the record, init first). Only a record
/// with the resource `trace` or the designated timeline reader may ask.
pub const SERIALS: u16 = 15;

/// The version of the protocol, in the header of each request. Version 2:
/// BUDGET (number 13). Version 3: the CPU set of an adoption is a last word of
/// 64 bits.
pub const VERSION: u16 = 3;

/// The methods of init with their numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Start = 1,
    Register = 2,
    Connect = 3,
    Heartbeat = 4,
    List = 5,
    Stats = 6,
    Ping = 7,
    Adopt = 8,
    Adopted = 9,
    Replaced = 11,
    Ready = 12,
    Budget = 13,
    Shutdown = 14,
}

impl Method {
    pub const ALL: [Method; 13] = [
        Method::Start,
        Method::Register,
        Method::Connect,
        Method::Heartbeat,
        Method::List,
        Method::Stats,
        Method::Ping,
        Method::Adopt,
        Method::Adopted,
        Method::Replaced,
        Method::Ready,
        Method::Budget,
        Method::Shutdown,
    ];

    pub const fn number(self) -> u16 {
        self as u16
    }

    pub fn from_number(number: u16) -> Option<Method> {
        Method::ALL.into_iter().find(|m| m.number() == number)
    }

    /// The header of a request of this method.
    pub const fn header(self) -> Header {
        Header::new(self.number(), VERSION)
    }
}

/// The reply to ADOPT that is no refusal (the text above):
///
/// | Bytes | Field |
/// |---|---|
/// | 0..8 | status 0 (proto_wire::reply) |
/// | 8..16 | ticket |
/// | 16..24 | quota in bytes |
/// | 24..28 | room for handles |
/// | 28 | ceiling |
/// | 29 | priority of the first thread |
/// | 30 | root: 0 or 1 |
/// | 31 | 0 |
/// | 32..48 | the program's name in the boot image |
/// | 48..56 | the level `free` of the record (process_create x2), 0 for the ceiling |
/// | 56..64 | CPU mask of the record (`abi::first_cpus`) |
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Adoption {
    pub ticket: u64,
    pub quota: u64,
    pub handle_limit: u32,
    pub ceiling: u8,
    pub priority: u8,
    pub root: bool,
    /// The CPUs of the record (kernel spec 13.4): init has cut the mask of
    /// the table to the CPUs that are up.
    pub cpus: u64,
    pub program: Name,
    /// The level a thread of the process with no budget works at most (the
    /// record's `free`), 0 for the ceiling.
    pub free: u8,
}

impl Adoption {
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        w.bytes(&proto_wire::reply(Status::Ok))?;
        w.u64(self.ticket)?;
        w.u64(self.quota)?;
        w.u32(self.handle_limit)?;
        w.bytes(&[self.ceiling, self.priority, u8::from(self.root), 0])?;
        w.name(Some(self.program))?;
        w.u64(u64::from(self.free))?;
        w.u64(self.cpus)
    }

    /// BAD_SIZE unless `bytes` hold status 0 and the fields in their
    /// layout, with a root byte of 0 or 1, a zero byte 31, a name and a `free` up to the
    /// ceiling.
    pub fn read(bytes: &[u8]) -> Result<Adoption, Status> {
        let mut r = Reader::new(bytes);
        if r.u32()? != 0 || r.u32()? != 0 {
            return Err(Status::BadSize);
        }
        let (ticket, quota, handle_limit) = (r.u64()?, r.u64()?, r.u32()?);
        let b = r.bytes(4)?;
        if b[2] > 1 || b[3] != 0 {
            return Err(Status::BadSize);
        }
        let program = r.name()?.ok_or(Status::BadSize)?;
        let free = r.u64()?;
        let cpus = r.u64()?;
        r.finish()?;
        if free > u64::from(b[0]) {
            return Err(Status::BadSize);
        }
        Ok(Adoption {
            ticket,
            quota,
            handle_limit,
            ceiling: b[0],
            priority: b[1],
            root: b[2] == 1,
            cpus,
            program,
            free: free as u8,
        })
    }
}

/// The label of the notifications of binding `i` of a record with more than
/// one binding: init binds each line through a session of the service's
/// registered channel with `binding_label(i)`, so that the interrupt of a
/// line comes to the service with the label of its binding and the service
/// tells its devices apart. Bit 61 keeps the labels apart from those init
/// gives the service's clients (a count from 1) and from those a service
/// gives itself (the clones of proto_wire, bit 63, and the passes of
/// proto_net, bit 62). The session goes when init closes it after the
/// binding: the service sees CLIENT_GONE of the label once, and the binding
/// keeps the label.
pub const BINDING_LABEL: u64 = 1 << 61;

pub const fn binding_label(i: usize) -> u64 {
    BINDING_LABEL | i as u64
}

/// Names in a reply to START: one per handle a message carries.
pub const START_NAMES: usize = MESSAGE_HANDLES;
/// The bytes of a reply to START before its piece of arguments.
pub const START_FIXED: usize = HEADER_LEN + START_NAMES * NAME_LEN;
/// The longest piece of arguments one reply carries.
pub const START_PIECE_MAX: usize = MESSAGE_MAX - START_FIXED;
/// The flag of the last reply to START.
pub const LAST: u16 = 1;

/// The operations of BUDGET, the first u32 of its body.
pub const BUDGET_ASK: u32 = 1;
pub const BUDGET_RELEASE: u32 = 2;
pub const BUDGET_SHARES: u32 = 3;

/// The kernel status of a BUDGET whose share is not there.
pub const FULL_SHARE: abi::Error = abi::Error::LimitReached;

/// The pending replenishments of a budget, 1 to this (the ring of the kernel).
pub const BUDGET_REPL_MAX: u32 = 4;

/// The body of BUDGET ASK after the operation, 40 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetAsk {
    pub cpu: u32,
    /// The level the thread falls to when its budget is gone.
    pub low: u32,
    /// Pending replenishments, 1 to `BUDGET_REPL_MAX`.
    pub max_repl: u32,
    pub flags: u32,
    /// The number of the budget this one replaces, 0 for none.
    pub replace: u32,
    pub reserved: u32,
    pub c_ns: u64,
    pub t_ns: u64,
}

impl BudgetAsk {
    pub const LEN: usize = 40;

    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        w.u32(self.cpu)?;
        w.u32(self.low)?;
        w.u32(self.max_repl)?;
        w.u32(self.flags)?;
        w.u32(self.replace)?;
        w.u32(self.reserved)?;
        w.u64(self.c_ns)?;
        w.u64(self.t_ns)
    }

    /// BAD_SIZE for a body that is short; INVALID_ARGS for a flag or a
    /// reserved word that is not zero.
    pub fn read(r: &mut Reader<'_>) -> Result<BudgetAsk, Status> {
        let ask = BudgetAsk {
            cpu: r.u32()?,
            low: r.u32()?,
            max_repl: r.u32()?,
            flags: r.u32()?,
            replace: r.u32()?,
            reserved: r.u32()?,
            c_ns: r.u64()?,
            t_ns: r.u64()?,
        };
        if ask.flags != 0 || ask.reserved != 0 {
            return Err(Status::Kernel(abi::Error::InvalidArgs));
        }
        Ok(ask)
    }
}

/// The kinds of SHUTDOWN: power the machine off, or reset it.
pub const SHUTDOWN_OFF: u32 = 0;
pub const SHUTDOWN_RESET: u32 = 1;

/// The label of the stop notice: init sends it, through a copy of the
/// channel a service registered, with NOTIFY and this label, to ask the
/// service to stop (rt::service calls `Service::stop`, which by default
/// exits at once). The count of labels init gives from 1 never comes near
/// it, and the marks of the other protocols (bits 59 to 63) are not in it.
pub const STOP_NOTICE: u64 = (1 << 58) | 0x5354_4f50;

/// The bit of a nudge on the stop notice's label: a service that sends no sign of
/// life gets it from init at the first missed one (init::watch), and answers
/// with one line of what its heartbeat knows (rt::service). It asks nothing
/// else: the service goes on, and sends no sign of life for it.
pub const PROBE_BIT: u64 = 1 << 1;

/// Whether a notification that carries the label STOP_NOTICE with `bits` asks
/// the service to stop: any bit but CLIENT_GONE and PROBE_BIT does. The
/// CLIENT_GONE of the copy init made for the notice, which may come by itself
/// (on several CPUs the kernel can deliver it apart from the notify), asks
/// nothing and is no client of the service either: the loop swallows it.
pub const fn wants_stop(bits: u64) -> bool {
    bits & !(abi::CLIENT_GONE | PROBE_BIT) != 0
}

/// Whether a notification that carries the label STOP_NOTICE with `bits` is
/// the nudge of a suspect service (PROBE_BIT). A stop asked in the same
/// notification wins (`wants_stop`).
pub const fn wants_probe(bits: u64) -> bool {
    bits & PROBE_BIT != 0
}

/// The body of SHUTDOWN, 8 bytes: `kind` (SHUTDOWN_OFF or SHUTDOWN_RESET)
/// and `flags`, zero. Only the record named `power` and the process service
/// (`posix`, for root's signal to PID 1) may ask: any other gets BAD_STATE; INVALID_ARGS for a `kind` past SHUTDOWN_RESET or a `flags`
/// that is not zero, BAD_SIZE for a body of another size. Init answers at
/// once and stops its services in waves, the reverse of their connections
/// (init::shutdown), then exits with abi::INIT_END_OFF or INIT_END_RESET;
/// a second SHUTDOWN while it stops gets 0 and changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShutdownAsk {
    pub kind: u32,
    pub flags: u32,
}

impl ShutdownAsk {
    pub const LEN: usize = 8;

    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        w.u32(self.kind)?;
        w.u32(self.flags)
    }

    pub fn read(r: &mut Reader<'_>) -> Result<ShutdownAsk, Status> {
        let ask = ShutdownAsk {
            kind: r.u32()?,
            flags: r.u32()?,
        };
        if ask.kind > SHUTDOWN_RESET || ask.flags != 0 {
            return Err(Status::Kernel(abi::Error::InvalidArgs));
        }
        Ok(ask)
    }
}

/// The body of BUDGET RELEASE after the operation, 12 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetRelease {
    pub id: u32,
    pub flags: u32,
    pub reserved: u32,
}

impl BudgetRelease {
    pub const LEN: usize = 12;

    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        w.u32(self.id)?;
        w.u32(self.flags)?;
        w.u32(self.reserved)
    }

    pub fn read(r: &mut Reader<'_>) -> Result<BudgetRelease, Status> {
        let release = BudgetRelease {
            id: r.u32()?,
            flags: r.u32()?,
            reserved: r.u32()?,
        };
        if release.flags != 0 || release.reserved != 0 {
            return Err(Status::Kernel(abi::Error::InvalidArgs));
        }
        Ok(release)
    }
}

/// The most entries one reply of SHARES carries.
pub const BUDGET_SHARES_MAX: u32 = 64;

/// The body of BUDGET SHARES after the operation, 16 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetSharesAsk {
    pub first: u32,
    pub flags: u32,
    pub reserved: u32,
    pub count: u32,
}

impl BudgetSharesAsk {
    pub const LEN: usize = 16;

    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        w.u32(self.first)?;
        w.u32(self.flags)?;
        w.u32(self.reserved)?;
        w.u32(self.count)
    }

    pub fn read(r: &mut Reader<'_>) -> Result<BudgetSharesAsk, Status> {
        let ask = BudgetSharesAsk {
            first: r.u32()?,
            flags: r.u32()?,
            reserved: r.u32()?,
            count: r.u32()?,
        };
        if ask.flags != 0 || ask.reserved != 0 {
            return Err(Status::Kernel(abi::Error::InvalidArgs));
        }
        Ok(ask)
    }
}

/// The head of the reply of SHARES after the status and a zero u32, 16
/// bytes: `flags`, a reserved word, the CPUs the table covers (0 for none) and
/// the number of `BudgetShare` entries that follow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetSharesHead {
    pub flags: u32,
    pub reserved: u32,
    pub cpus: u32,
    pub count: u32,
}

impl BudgetSharesHead {
    pub const LEN: usize = 16;

    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        w.u32(self.flags)?;
        w.u32(self.reserved)?;
        w.u32(self.cpus)?;
        w.u32(self.count)
    }

    pub fn read(r: &mut Reader<'_>) -> Result<BudgetSharesHead, Status> {
        let head = BudgetSharesHead {
            flags: r.u32()?,
            reserved: r.u32()?,
            cpus: r.u32()?,
            count: r.u32()?,
        };
        if head.flags != 0 || head.reserved != 0 || head.count > BUDGET_SHARES_MAX {
            return Err(Status::Kernel(abi::Error::InvalidArgs));
        }
        Ok(head)
    }
}

/// One entry of the reply of SHARES, 8 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetShare {
    pub total_ppm: u32,
    pub used_ppm: u32,
}

impl BudgetShare {
    pub const LEN: usize = 8;

    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        w.u32(self.total_ppm)?;
        w.u32(self.used_ppm)
    }

    pub fn read(r: &mut Reader<'_>) -> Result<BudgetShare, Status> {
        Ok(BudgetShare {
            total_ppm: r.u32()?,
            used_ppm: r.u32()?,
        })
    }
}

/// A reply to START that is no refusal (the table above).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StartReply<'a> {
    pub last: bool,
    /// Name i names handle i of the reply; None past their count.
    pub names: [Option<Name>; START_NAMES],
    pub args: &'a [u8],
}

impl<'a> StartReply<'a> {
    /// BAD_SIZE for a piece longer than START_PIECE_MAX.
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        let len = u16::try_from(self.args.len()).map_err(|_| Status::BadSize)?;
        if usize::from(len) > START_PIECE_MAX {
            return Err(Status::BadSize);
        }
        w.u32(Status::Ok.code())?;
        w.u16(if self.last { LAST } else { 0 })?;
        w.u16(len)?;
        for name in self.names {
            w.name(name)?;
        }
        w.bytes(self.args)
    }

    /// The reply in `bytes`, which came with `handles` handles: BAD_SIZE
    /// unless its status is 0, its flags are LAST or 0, its piece is at
    /// most START_PIECE_MAX and the bytes after the names, and exactly the
    /// first `handles` names are there.
    pub fn read(bytes: &'a [u8], handles: usize) -> Result<StartReply<'a>, Status> {
        let mut r = Reader::new(bytes);
        let (status, flags, len) = (r.u32()?, r.u16()?, usize::from(r.u16()?));
        if status != 0 || flags & !LAST != 0 || len > START_PIECE_MAX || handles > START_NAMES {
            return Err(Status::BadSize);
        }
        let mut names = [None; START_NAMES];
        for (i, name) in names.iter_mut().enumerate() {
            *name = r.name()?;
            if name.is_some() != (i < handles) {
                return Err(Status::BadSize);
            }
        }
        let args = r.bytes(len)?;
        r.finish()?;
        Ok(StartReply {
            last: flags == LAST,
            names,
            args,
        })
    }
}

/// A reply to REGISTER that is no refusal (spec 13.4): the layout of
/// `StartReply` with LAST and no arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegisterReply {
    /// Name i names handle i of the reply, the windows first; None past
    /// their count.
    pub names: [Option<Name>; START_NAMES],
}

impl RegisterReply {
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        StartReply {
            last: true,
            names: self.names,
            args: &[],
        }
        .write(w)
    }

    /// The reply in `bytes`, which came with `handles` handles: BAD_SIZE
    /// unless it is a StartReply (StartReply::read) with LAST and no
    /// arguments.
    pub fn read(bytes: &[u8], handles: usize) -> Result<RegisterReply, Status> {
        let reply = StartReply::read(bytes, handles)?;
        if !reply.last || !reply.args.is_empty() {
            return Err(Status::BadSize);
        }
        Ok(RegisterReply { names: reply.names })
    }
}

/// A request of CONNECT: the name of the service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Connect {
    pub name: Name,
}

impl Connect {
    /// The header of CONNECT, then the name.
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        Method::Connect.header().write(w)?;
        w.name(Some(self.name))
    }

    /// The request from `body`, its bytes after the header: BAD_SIZE
    /// unless they are one name of 16 bytes (Name::from_field); 16
    /// zeros give BAD_SIZE too.
    pub fn read(mut body: Reader<'_>) -> Result<Connect, Status> {
        let name = body.name()?.ok_or(Status::BadSize)?;
        body.finish()?;
        Ok(Connect { name })
    }
}

/// The records of a reply to LIST at most.
pub const LIST_PAGE: usize = 8;
/// The bytes of a record in a reply to LIST.
pub const RECORD_LEN: usize = 48;
/// The bytes of a reply to LIST before its records.
pub const LIST_FIXED: usize = 8;

/// A request of LIST: the first record of the page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListRequest {
    pub first: u16,
}

impl ListRequest {
    /// The header of LIST, the first record and six zeros.
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        Method::List.header().write(w)?;
        w.u16(self.first)?;
        w.bytes(&[0; 6])
    }

    /// The request from `body`, its bytes after the header: BAD_SIZE
    /// unless they are the first record and six zeros.
    pub fn read(mut body: Reader<'_>) -> Result<ListRequest, Status> {
        let first = body.u16()?;
        if body.bytes(6)? != [0; 6] {
            return Err(Status::BadSize);
        }
        body.finish()?;
        Ok(ListRequest { first })
    }
}

/// The state of a record in a reply to LIST.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Loaded; a service waits for its REGISTER.
    Starting = 0,
    Running = 1,
    /// Its load waits for init's worker thread or runs.
    Loading = 2,
    /// It waits out its pause before a restart.
    Paused = 3,
    /// Its start waits for init's quota.
    Quota = 4,
    /// The teardown or the kill of its instance waits or runs.
    Stopping = 5,
    /// Failed too often; it is not started again.
    Broken = 6,
    /// Ended, and its policy does not start it again.
    Ended = 7,
}

impl State {
    pub const ALL: [State; 8] = [
        State::Starting,
        State::Running,
        State::Loading,
        State::Paused,
        State::Quota,
        State::Stopping,
        State::Broken,
        State::Ended,
    ];

    pub const fn byte(self) -> u8 {
        self as u8
    }

    pub fn from_byte(byte: u8) -> Option<State> {
        State::ALL.into_iter().find(|s| s.byte() == byte)
    }
}

/// A record in a reply to LIST (the table above).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub name: Name,
    pub state: State,
    pub priority: u8,
    pub ceiling: u8,
    pub client: bool,
    /// Failures in the last 60 s.
    pub failures: u8,
    pub restarts: u32,
    pub live: u32,
    pub retired: u32,
    pub limit: u32,
    pub quota_pages: u32,
    pub used_pages: u32,
}

impl Record {
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        w.name(Some(self.name))?;
        w.bytes(&[
            self.state.byte(),
            self.priority,
            self.ceiling,
            u8::from(self.client),
            self.failures,
            0,
            0,
            0,
        ])?;
        for n in [
            self.restarts,
            self.live,
            self.retired,
            self.limit,
            self.quota_pages,
            self.used_pages,
        ] {
            w.u32(n)?;
        }
        Ok(())
    }

    /// BAD_SIZE for a record without a name, of a state or kind not in
    /// the table, or with bytes that must be zero and are not.
    pub fn read(r: &mut Reader<'_>) -> Result<Record, Status> {
        let name = r.name()?.ok_or(Status::BadSize)?;
        let b = r.bytes(8)?;
        let state = State::from_byte(b[0]).ok_or(Status::BadSize)?;
        if b[3] > 1 || b[5..] != [0; 3] {
            return Err(Status::BadSize);
        }
        Ok(Record {
            name,
            state,
            priority: b[1],
            ceiling: b[2],
            client: b[3] == 1,
            failures: b[4],
            restarts: r.u32()?,
            live: r.u32()?,
            retired: r.u32()?,
            limit: r.u32()?,
            quota_pages: r.u32()?,
            used_pages: r.u32()?,
        })
    }
}

/// A reply to LIST that is no refusal: up to LIST_PAGE records and the
/// count of records in all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListReply {
    pub total: u16,
    records: [Option<Record>; LIST_PAGE],
    count: usize,
}

impl ListReply {
    /// A page with no records yet, of `total` records in all.
    pub const fn new(total: u16) -> ListReply {
        ListReply {
            total,
            records: [None; LIST_PAGE],
            count: 0,
        }
    }

    /// Adds `record` to the page; it comes back when the page holds
    /// LIST_PAGE.
    pub fn push(&mut self, record: Record) -> Result<(), Record> {
        let slot = self.records.get_mut(self.count).ok_or(record)?;
        *slot = Some(record);
        self.count += 1;
        Ok(())
    }

    /// The records of the page, in order.
    pub fn records(&self) -> impl Iterator<Item = &Record> {
        self.records[..self.count].iter().flatten()
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        w.u32(Status::Ok.code())?;
        w.u16(self.count as u16)?;
        w.u16(self.total)?;
        for record in self.records() {
            record.write(w)?;
        }
        Ok(())
    }

    /// The reply in `bytes`: BAD_SIZE unless its status is 0, it has at
    /// most LIST_PAGE records and exactly their bytes, and each record
    /// reads (Record::read).
    pub fn read(bytes: &[u8]) -> Result<ListReply, Status> {
        let mut r = Reader::new(bytes);
        let (status, count, total) = (r.u32()?, usize::from(r.u16()?), r.u16()?);
        if status != 0 || count > LIST_PAGE || r.left() != count * RECORD_LEN {
            return Err(Status::BadSize);
        }
        let mut reply = ListReply::new(total);
        for _ in 0..count {
            let _ = reply.push(Record::read(&mut r)?);
        }
        r.finish()?;
        Ok(reply)
    }
}

/// The work of init's worker thread (spec 13.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Work {
    /// Loads an instance of a record (rt::loader::spawn).
    Load = 1,
    /// Closes init's handles of an instance that ended.
    Teardown = 2,
    /// Kills an instance that went silent, then tears it down.
    Kill = 3,
    /// Shows what is left of the kernel log once its reader, the
    /// console's driver, ended for good.
    ShowLog = 4,
    /// One poll of the boot data exchange with the network service (`BOOT_DATA`): a call that
    /// never waits.
    BootData = 5,
}

impl Work {
    pub const fn byte(self) -> u8 {
        self as u8
    }

    pub fn from_byte(byte: u8) -> Option<Work> {
        [
            Work::Load,
            Work::Teardown,
            Work::Kill,
            Work::ShowLog,
            Work::BootData,
        ]
        .into_iter()
        .find(|w| w.byte() == byte)
    }
}

/// The bytes of a reply to STATS.
pub const STATS_LEN: usize = 104;

/// A reply to STATS that is no refusal (the table above).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stats {
    pub kernel: KernelStats,
    /// The work of init's worker thread and the place in init's table of
    /// the record it works for; None with no work.
    pub job: Option<(Work, u8)>,
    pub worker_priority: u8,
    pub worker_effective: u8,
    /// abi::ThreadInfo's state as THREAD_STATE gives it in x1.
    pub worker_state: u8,
    pub pending: u8,
    /// The worker took its work from init and does it; false before and
    /// with no work.
    pub begun: bool,
    pub free_pages: u64,
    pub labels: u64,
}

impl Stats {
    /// BAD_SIZE for a record at place 255, which has no byte.
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        w.u32(Status::Ok.code())?;
        w.u32(0)?;
        for word in self.kernel.to_words() {
            w.u64(word)?;
        }
        let (work, record) = match self.job {
            Some((work, record)) => (work.byte(), record.checked_add(1).ok_or(Status::BadSize)?),
            None => (0, 0),
        };
        w.bytes(&[
            work,
            record,
            self.worker_priority,
            self.worker_effective,
            self.worker_state,
            self.pending,
            u8::from(self.begun && self.job.is_some()),
            0,
        ])?;
        w.u64(self.free_pages)?;
        w.u64(self.labels)
    }

    /// The reply in `bytes`: BAD_SIZE unless it is STATS_LEN bytes with
    /// status 0, the bytes that must be zero are, the work and its record
    /// are both there or both 0, and byte 86 is 0, or 1 with a work.
    pub fn read(bytes: &[u8]) -> Result<Stats, Status> {
        let mut r = Reader::new(bytes);
        if r.u32()? != 0 || r.u32()? != 0 {
            return Err(Status::BadSize);
        }
        let mut words = [0; 9];
        for word in &mut words {
            *word = r.u64()?;
        }
        let b = r.bytes(8)?;
        let job = match (b[0], b[1]) {
            (0, 0) => None,
            (work, record @ 1..) => {
                Some((Work::from_byte(work).ok_or(Status::BadSize)?, record - 1))
            }
            _ => return Err(Status::BadSize),
        };
        if b[6] > u8::from(job.is_some()) || b[7] != 0 {
            return Err(Status::BadSize);
        }
        let stats = Stats {
            kernel: KernelStats::from_words(words),
            job,
            worker_priority: b[2],
            worker_effective: b[3],
            worker_state: b[4],
            pending: b[5],
            begun: b[6] == 1,
            free_pages: r.u64()?,
            labels: r.u64()?,
        };
        r.finish()?;
        Ok(stats)
    }
}

/// The own arguments of a record at most.
pub const OWN_ARGS_MAX: usize = 232;
/// The bytes of the arguments of a service before its own.
pub const SERVICE_ARGS_FIXED: usize = 24;

/// The word by which a disk service of a controller with a volatile write cache tells init, and
/// init tells the instance that follows it, what the cache may owe (stafeto#1768). It lies in the
/// first DMA object of the record, which init makes for each instance, seeds before the service
/// runs and reads once the device of the instance stopped.
pub mod cache_debt {
    /// Where the word (u32) lies in the object: a page the driver's queues leave free.
    pub const AT: usize = 0x7000;
    /// Where the disk service leaves for init the time its controller names for a shutdown
    /// (u32, microseconds: RTD3E of Identify Controller, 0 when it names none).
    pub const SHUTDOWN_US_AT: usize = AT + 4;
    /// A write ended well since the last FLUSH that did.
    pub const UNFLUSHED: u32 = 1;
    /// Answered writes may be gone: the next FLUSH answers IO, once.
    pub const OWED: u32 = 2;

    /// Whether the instance that follows owes its client the error. `word` is what the ended one
    /// left; `skipped` says that init left out the shutdown that commits the cache.
    pub const fn carried(word: u32, skipped: bool) -> bool {
        word & OWED != 0 || skipped && word & UNFLUSHED != 0
    }
}

/// The 16-bit epoch of the descriptions of a service instance, made from
/// its `instance` (`ServiceArgs::instance`): never 0, and one more for each
/// consecutive instance until 0xFFFF of them have passed.
pub const fn instance_epoch(instance: u32) -> u16 {
    (instance % 0xFFFF) as u16 + 1
}

/// The arguments init gives a record of its table (the text above).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceArgs<'a> {
    pub period_ns: u64,
    pub deadline_ns: u64,
    /// The count of starts of the record before this one: 0 for the first
    /// process of the record, one more for each restart. A client has 0.
    pub instance: u32,
    /// Where the first heartbeat of the record stands in the period, in microseconds: its number
    /// among the services of the table times the period over their count, so that the services
    /// do not beat at the same instant (`services/init` `table::phase_us`).
    pub phase_us: u32,
    pub own: &'a [u8],
}

impl<'a> ServiceArgs<'a> {
    /// BAD_SIZE for more than OWN_ARGS_MAX bytes of its own.
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        if self.own.len() > OWN_ARGS_MAX {
            return Err(Status::BadSize);
        }
        w.u64(self.period_ns)?;
        w.u64(self.deadline_ns)?;
        w.u32(self.instance)?;
        w.u32(self.phase_us)?;
        w.bytes(self.own)
    }

    /// The arguments in `bytes`: BAD_SIZE when they end before 24 bytes or
    /// have more than OWN_ARGS_MAX of their own.
    pub fn read(bytes: &'a [u8]) -> Result<ServiceArgs<'a>, Status> {
        let mut r = Reader::new(bytes);
        let (period_ns, deadline_ns) = (r.u64()?, r.u64()?);
        let instance = r.u32()?;
        let phase_us = r.u32()?;
        let own = r.bytes(r.left())?;
        if own.len() > OWN_ARGS_MAX {
            return Err(Status::BadSize);
        }
        Ok(ServiceArgs {
            period_ns,
            deadline_ns,
            instance,
            phase_us,
            own,
        })
    }
}

/// The grants one table gives the process service at most.
pub const GRANTS_MAX: usize = 4;
/// The longest path of a grant (a path the loader reports is not longer).
pub const GRANT_PATH_MAX: usize = 63;
/// The longest name of a grant or of the init record it is under.
pub const GRANT_NAME_MAX: usize = 15;
/// The pages of the smallest grant: 64 MiB, below which the rule of a child
/// of fork gives as much already.
pub const GRANT_PAGES_MIN: u32 = 64 * 256;

/// One grant of quota (spec 2, 3.12.2, K5): a program, the part of the
/// table it works in, the quota of one place and how many places and
/// generations of fork have one. A line of text in the own arguments of the
/// process service:
///
/// `grant <name> program=<path> under=<init record> memory=<size> places=<n> depth=<n>`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantLine {
    pub name: [u8; GRANT_NAME_MAX + 1],
    pub program: [u8; GRANT_PATH_MAX + 1],
    pub under: [u8; GRANT_NAME_MAX + 1],
    /// The quota of one place, in pages.
    pub pages: u32,
    pub places: u8,
    pub depth: u8,
}

fn text(field: &[u8]) -> &[u8] {
    &field[..field.iter().position(|&b| b == 0).unwrap_or(field.len())]
}

impl GrantLine {
    pub const ZERO: GrantLine = GrantLine {
        name: [0; GRANT_NAME_MAX + 1],
        program: [0; GRANT_PATH_MAX + 1],
        under: [0; GRANT_NAME_MAX + 1],
        pages: 0,
        places: 0,
        depth: 0,
    };

    pub fn name(&self) -> &[u8] {
        text(&self.name)
    }

    /// The exact path of the file the loader opened.
    pub fn program(&self) -> &[u8] {
        text(&self.program)
    }

    /// The name of the init record whose processes may hold places.
    pub fn under(&self) -> &[u8] {
        text(&self.under)
    }
}

/// The grants of a table, at most GRANTS_MAX.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grants {
    pub lines: [GrantLine; GRANTS_MAX],
    pub len: usize,
}

/// Why the lines were refused: the number of the first line at fault, from 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantsError(pub usize);

fn name_ok(name: &[u8], capitals: bool) -> bool {
    !name.is_empty()
        && name.len() <= GRANT_NAME_MAX
        && name.iter().all(|&b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || b == b'-'
                || (capitals && (b.is_ascii_uppercase() || b == b'_'))
        })
}

fn path_ok(path: &[u8]) -> bool {
    path.first() == Some(&b'/')
        && path.len() <= GRANT_PATH_MAX
        && path.len() > 1
        && path[1..]
            .split(|&b| b == b'/')
            .all(|part| !part.is_empty() && part != b"." && part != b"..")
}

/// A decimal number of digits alone (no sign).
fn number(text: &[u8]) -> Option<u64> {
    if text.is_empty() || !text.iter().all(u8::is_ascii_digit) {
        return None;
    }
    core::str::from_utf8(text).ok()?.parse().ok()
}

fn size_pages(text: &[u8]) -> Option<u32> {
    let (digits, unit) = text.split_at(text.len().checked_sub(1)?);
    let number: u64 = number(digits)?;
    let bytes = number.checked_mul(match unit[0] {
        b'K' => 1 << 10,
        b'M' => 1 << 20,
        b'G' => 1 << 30,
        _ => return None,
    })?;
    let pages = u32::try_from(bytes / 4096).ok()?;
    (bytes % 4096 == 0 && pages >= GRANT_PAGES_MIN).then_some(pages)
}

fn small(text: &[u8], most: u8) -> Option<u8> {
    let n: u8 = u8::try_from(number(text)?).ok()?;
    (1..=most).contains(&n).then_some(n)
}

fn copy_into<const N: usize>(into: &mut [u8; N], from: &[u8]) {
    into[..from.len()].copy_from_slice(from);
}

fn parse_line(line: &[u8]) -> Option<GrantLine> {
    let mut words = line.split(|&b| b == b' ').filter(|w| !w.is_empty());
    if words.next()? != b"grant" {
        return None;
    }
    let name = words.next()?;
    if !name_ok(name, false) {
        return None;
    }
    let mut out = GrantLine::ZERO;
    copy_into(&mut out.name, name);
    let mut seen = 0u8;
    for word in words {
        let eq = word.iter().position(|&b| b == b'=')?;
        let (key, value) = (&word[..eq], &word[eq + 1..]);
        let (bit, ok) = match key {
            b"program" => (
                1,
                path_ok(value).then(|| copy_into(&mut out.program, value)),
            ),
            b"under" => (
                2,
                name_ok(value, true).then(|| copy_into(&mut out.under, value)),
            ),
            b"memory" => (4, size_pages(value).map(|p| out.pages = p)),
            b"places" => (8, small(value, 8).map(|n| out.places = n)),
            b"depth" => (16, small(value, 4).map(|n| out.depth = n)),
            _ => return None,
        };
        if seen & bit != 0 || ok.is_none() {
            return None;
        }
        seen |= bit;
    }
    (seen == 31).then_some(out)
}

/// The line of the own arguments of the process service that lists the roots its table registers
/// (`proto_process::ROOT_TERMINAL` and the others, by number, separated by commas): `roots=0,1,4\n`.
/// A TakeRoot for a root that is not in the list answers ABSENT at once. Init builds the line from
/// its table; `Grants::parse` leaves it out.
pub const ROOTS_PREFIX: &[u8] = b"roots=";
/// The longest line `write_roots` writes: the prefix, seven numbers, six commas and the newline.
pub const ROOTS_LINE_MAX: usize =
    ROOTS_PREFIX.len() + proto_process::ROOTS + (proto_process::ROOTS - 1) + 1;
// One digit for each root, so a root number is below 10.
const _: () = assert!(proto_process::ROOTS <= 10);

/// Writes the line of the roots in `mask` (bit n for root n, below 10) into `out`, and returns its
/// length. An empty mask writes the line with no number, which lists no root.
pub fn write_roots(mask: u32, out: &mut [u8; ROOTS_LINE_MAX]) -> usize {
    out[..ROOTS_PREFIX.len()].copy_from_slice(ROOTS_PREFIX);
    let mut at = ROOTS_PREFIX.len();
    let mut first = true;
    for root in 0..proto_process::ROOTS as u8 {
        if mask & (1 << root) != 0 {
            if !first {
                out[at] = b',';
                at += 1;
            }
            out[at] = b'0' + root;
            at += 1;
            first = false;
        }
    }
    out[at] = b'\n';
    at + 1
}

/// The roots the own arguments `own` list, as a mask: None when they have no line of roots (the
/// process service then answers UNREGISTERED alone), or when the line is at fault.
pub fn roots_mask(own: &[u8]) -> Option<u32> {
    let line = own
        .split(|&b| b == b'\n')
        .find(|line| line.starts_with(ROOTS_PREFIX))?;
    let mut mask = 0;
    for word in line[ROOTS_PREFIX.len()..]
        .split(|&b| b == b',')
        .filter(|w| !w.is_empty())
    {
        let n = number(word)?;
        if n >= 32 {
            return None;
        }
        mask |= 1 << n;
    }
    Some(mask)
}

impl Grants {
    pub const NONE: Grants = Grants {
        lines: [GrantLine::ZERO; GRANTS_MAX],
        len: 0,
    };

    /// The grants in the own arguments `own` of the process service: lines
    /// of text separated by `\n` (empty ones and ones that begin with `#`
    /// are left out). One line at fault refuses all of them.
    pub fn parse(own: &[u8]) -> Result<Grants, GrantsError> {
        let mut grants = Grants::NONE;
        for (n, line) in own.split(|&b| b == b'\n').enumerate() {
            let line = text(line);
            if line.iter().all(|&b| b == b' ') || line[0] == b'#' || line.starts_with(ROOTS_PREFIX)
            {
                continue;
            }
            let parsed = parse_line(line).ok_or(GrantsError(n + 1))?;
            if grants.len == GRANTS_MAX
                || grants.lines[..grants.len]
                    .iter()
                    .any(|g| g.name() == parsed.name() || g.program() == parsed.program())
            {
                return Err(GrantsError(n + 1));
            }
            grants.lines[grants.len] = parsed;
            grants.len += 1;
        }
        Ok(grants)
    }

    pub fn lines(&self) -> &[GrantLine] {
        &self.lines[..self.len]
    }

    /// The grant for the file the loader opened from `path`: its number.
    pub fn find(&self, path: &[u8]) -> Option<usize> {
        (!path.is_empty()).then_some(())?;
        self.lines().iter().position(|g| g.program() == path)
    }

    /// The pages all the places of all the grants hold when taken.
    pub fn pages_total(&self) -> u64 {
        self.lines()
            .iter()
            .map(|g| u64::from(g.places) * u64::from(g.pages))
            .sum()
    }
}

/// The length of the reply to HEARTBEAT that is no refusal.
pub const HEARTBEAT_REPLY_LEN: usize = 12;

/// The reply to HEARTBEAT: status 0 and `counter`, the clock at the moment
/// init answered.
pub fn heartbeat_reply(counter: u64) -> [u8; HEARTBEAT_REPLY_LEN] {
    let mut bytes = [0; HEARTBEAT_REPLY_LEN];
    bytes[4..].copy_from_slice(&counter.to_le_bytes());
    bytes
}

/// The counter in a reply to HEARTBEAT: None for a refusal and for a reply
/// without one.
pub fn heartbeat_counter(reply: &[u8]) -> Option<u64> {
    let status = u32::from_le_bytes(reply.get(..4)?.try_into().ok()?);
    let counter = reply.get(4..HEARTBEAT_REPLY_LEN)?;
    (status == 0).then(|| u64::from_le_bytes(counter.try_into().expect("8 bytes")))
}

/// The hand-off of span batches from `traced` to `cwrelay` (decision 2026-12-20, part 4): a
/// channel and one buffer that init gives both records. The buffer is mapped at `BUFFER_AT`
/// for writing in `traced` and read-only in `cwrelay`. `traced` puts one batch of at most
/// `BATCH_MAX` bytes into it and calls the channel with `Request`; `cwrelay` sends the batch
/// upstream and answers with `Reply` carrying the same number. `traced` puts no second batch in
/// before the answer. The channel closes when `cwrelay` ends.
pub mod relay {
    /// The name of the channel in the start data of both records: the end with RECEIVE for
    /// `cwrelay`, the end with SEND for `traced`.
    pub const CHANNEL: &str = "relay";
    /// Where the buffer is mapped in both programs.
    pub const BUFFER_AT: usize = 0x14_0001_0000;
    /// The size of the buffer, and the longest batch.
    pub const BATCH_MAX: usize = 64 * 1024;
    /// The bytes of a request (the number and the length of the batch) and of a reply (the number
    /// and the outcome), each word low byte first.
    pub const MESSAGE_LEN: usize = 8;
    /// The batch went up and was accepted.
    pub const SENT: u32 = 0;
    /// The service refused the batch for good, or no role can send it: drop it.
    pub const REFUSED: u32 = 1;
    /// The batch may go again later.
    pub const RETRY: u32 = 2;

    /// The seconds `cwrelay` waits for before its next try for the user data, after `tries` tries
    /// that nothing answered: 2, 4, 8 and then 16. The first tries stay close together, since the
    /// network of an instance may come up late; where nothing answers (QEMU, a board) the program
    /// then asks rarely (stafeto#1310).
    pub const fn config_pause_s(tries: u32) -> u32 {
        // The break: every pause is 2 s, as the program waited before.
        if cfg!(feature = "break-cwrelay-pause") {
            return 2;
        }
        match tries {
            0 | 1 => 2,
            2 => 4,
            3 => 8,
            _ => 16,
        }
    }

    /// The bytes of a request for the batch `number` of `len` bytes.
    pub const fn request(number: u32, len: u32) -> [u8; MESSAGE_LEN] {
        let (n, l) = (number.to_le_bytes(), len.to_le_bytes());
        [n[0], n[1], n[2], n[3], l[0], l[1], l[2], l[3]]
    }

    /// The bytes of a reply for the batch `number` with `outcome`: the same layout.
    pub const fn reply(number: u32, outcome: u32) -> [u8; MESSAGE_LEN] {
        request(number, outcome)
    }

    /// The two words of a request or a reply, or `None` for a message of another length.
    pub fn words(bytes: &[u8]) -> Option<(u32, u32)> {
        let b: [u8; MESSAGE_LEN] = bytes.try_into().ok()?;
        Some((
            u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        ))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn the_pauses_before_the_next_try_for_the_user_data() {
            let pauses: [u32; 6] = core::array::from_fn(|i| config_pause_s(i as u32 + 1));
            assert_eq!(pauses, [2, 4, 8, 16, 16, 16]);
            assert_eq!(config_pause_s(u32::MAX), 16);
        }

        #[test]
        fn a_request_and_a_reply_read_back_and_other_lengths_are_none() {
            assert_eq!(words(&request(7, 65_536)), Some((7, 65_536)));
            assert_eq!(words(&reply(7, RETRY)), Some((7, 2)));
            assert_eq!(words(&[0; 7]), None);
            assert_eq!(words(&[0; 9]), None);
        }

        #[test]
        fn the_buffer_ends_before_the_live_page_of_the_ring_reader_starts_again() {
            // The live page (lib/trace) is at 0x14_0000_0000, one page long.
            const { assert!(BUFFER_AT >= 0x14_0000_0000 + 4096) };
        }
    }
}
#[cfg(any(feature = "vpn", test))]
mod vpn;

pub mod status;
#[cfg(any(feature = "vpn", test))]
pub use vpn::*;

#[cfg(test)]
mod tests {
    #[test]
    fn the_reply_to_heartbeat_carries_the_counter_after_a_status_of_zero() {
        let reply = heartbeat_reply(0x1122_3344_5566_7788);
        assert_eq!(reply.len(), HEARTBEAT_REPLY_LEN);
        assert_eq!(heartbeat_counter(&reply), Some(0x1122_3344_5566_7788));
        // A refusal, a reply of the status alone and a short one have none.
        assert_eq!(heartbeat_counter(&proto_wire::reply(Status::Ok)), None);
        let mut refused = reply;
        refused[..4].copy_from_slice(&Status::BadSize.code().to_le_bytes());
        assert_eq!(heartbeat_counter(&refused), None);
        assert_eq!(heartbeat_counter(&reply[..11]), None);
        assert_eq!(heartbeat_counter(&[]), None);
    }

    use super::*;

    fn name(s: &str) -> Option<Name> {
        Some(Name::new(s.as_bytes()).unwrap())
    }

    fn written(reply: &StartReply<'_>) -> Vec<u8> {
        let mut w = Writer::new();
        reply.write(&mut w).unwrap();
        w.as_bytes().to_vec()
    }

    #[test]
    fn adoption_round_trips_and_refuses_its_layout() {
        let adoption = Adoption {
            ticket: 0x1234_5678_9abc,
            quota: 512 * 4096,
            handle_limit: 32,
            ceiling: 31,
            priority: 30,
            root: true,
            cpus: 1 << 63 | 0b0011,
            program: name("posix-abi-probe").unwrap(),
            free: 30,
        };
        let mut w = Writer::new();
        adoption.write(&mut w).unwrap();
        assert_eq!(w.as_bytes().len(), 64);
        assert_eq!(Adoption::read(w.as_bytes()), Ok(adoption));
        let mut bad = w.as_bytes().to_vec();
        bad[30] = 2;
        assert_eq!(Adoption::read(&bad), Err(Status::BadSize));
        let mut byte = w.as_bytes().to_vec();
        byte[31] = 3;
        assert_eq!(Adoption::read(&byte), Err(Status::BadSize));
        let mut refusal = w.as_bytes().to_vec();
        refusal[0] = 1;
        assert_eq!(Adoption::read(&refusal), Err(Status::BadSize));
        assert_eq!(Adoption::read(&w.as_bytes()[..63]), Err(Status::BadSize));
        let mut above = w.as_bytes().to_vec();
        above[48] = 32;
        assert_eq!(Adoption::read(&above), Err(Status::BadSize));
    }

    #[test]
    fn start_reply_round_trips() {
        let args = [0xA5; 40];
        let reply = StartReply {
            last: true,
            names: [name("process"), name("thread"), None, None],
            args: &args,
        };
        let bytes = written(&reply);
        assert_eq!(bytes.len(), START_FIXED + 40);
        assert_eq!(bytes[..8], [0, 0, 0, 0, 1, 0, 40, 0]);
        assert_eq!(&bytes[8..15], b"process");
        assert_eq!(&bytes[24..30], b"thread");
        assert_eq!(bytes[40..72], [0; 32]);
        assert_eq!(bytes[72..], args);
        assert_eq!(StartReply::read(&bytes, 2), Ok(reply));
        let piece = StartReply {
            last: false,
            names: [name("0"), name("1"), name("2"), name("3")],
            args: &[],
        };
        let bytes = written(&piece);
        assert_eq!(bytes.len(), START_FIXED);
        assert_eq!(StartReply::read(&bytes, 4), Ok(piece));
        // A refusal is no reply of this layout.
        let refused = proto_wire::reply(Status::BadVersion);
        assert_eq!(StartReply::read(&refused, 0), Err(Status::BadSize));
        // Nor are flags other than LAST.
        let mut flagged = written(&piece);
        flagged[4] = 2;
        assert_eq!(StartReply::read(&flagged, 4), Err(Status::BadSize));
    }

    #[test]
    fn start_reply_refuses_names_past_the_handles() {
        let reply = StartReply {
            last: true,
            names: [name("process"), name("thread"), name("extra"), None],
            args: &[],
        };
        let bytes = written(&reply);
        assert_eq!(StartReply::read(&bytes, 3), Ok(reply));
        // A name without its handle, and a handle without its name.
        assert_eq!(StartReply::read(&bytes, 2), Err(Status::BadSize));
        assert_eq!(StartReply::read(&bytes, 4), Err(Status::BadSize));
        assert_eq!(StartReply::read(&bytes, 5), Err(Status::BadSize));
    }

    #[test]
    fn start_reply_refuses_a_long_args_length() {
        let long = [7; START_PIECE_MAX + 1];
        let mut w = Writer::new();
        let too_long = StartReply {
            last: true,
            names: [None; START_NAMES],
            args: &long,
        };
        assert_eq!(too_long.write(&mut w), Err(Status::BadSize));
        let most = StartReply {
            args: &long[..START_PIECE_MAX],
            ..too_long
        };
        let mut bytes = written(&most);
        assert_eq!(bytes.len(), MESSAGE_MAX);
        assert_eq!(StartReply::read(&bytes, 0), Ok(most));
        // A length past the most, or other than the bytes after the names.
        bytes[6..8].copy_from_slice(&(START_PIECE_MAX as u16 + 1).to_le_bytes());
        assert_eq!(StartReply::read(&bytes, 0), Err(Status::BadSize));
        bytes[6..8].copy_from_slice(&(START_PIECE_MAX as u16 - 1).to_le_bytes());
        assert_eq!(StartReply::read(&bytes, 0), Err(Status::BadSize));
        assert_eq!(
            StartReply::read(&bytes[..MESSAGE_MAX - 2], 0),
            Err(Status::BadSize)
        );
    }

    #[test]
    fn register_reply_is_the_start_layout() {
        let names = [name("rtc"), name("rtc-irq"), None, None];
        let reply = RegisterReply { names };
        let mut w = Writer::new();
        reply.write(&mut w).unwrap();
        let start = StartReply {
            last: true,
            names,
            args: &[],
        };
        assert_eq!(w.as_bytes(), written(&start));
        assert_eq!(w.as_bytes().len(), START_FIXED);
        assert_eq!(RegisterReply::read(w.as_bytes(), 2), Ok(reply));
        assert_eq!(
            StartReply::read(w.as_bytes(), 2),
            Ok(start),
            "rt reads it as a reply to START"
        );
        // A reply without LAST, or with arguments, is no reply to REGISTER.
        let piece = written(&StartReply {
            last: false,
            ..start
        });
        assert_eq!(RegisterReply::read(&piece, 2), Err(Status::BadSize));
        let with_args = written(&StartReply {
            args: &[1],
            ..start
        });
        assert_eq!(RegisterReply::read(&with_args, 2), Err(Status::BadSize));
        assert_eq!(RegisterReply::read(w.as_bytes(), 1), Err(Status::BadSize));
    }

    #[test]
    fn connect_request_round_trips() {
        let c = Connect {
            name: Name::new(b"echo").unwrap(),
        };
        let mut w = Writer::new();
        c.write(&mut w).unwrap();
        let bytes = w.as_bytes();
        assert_eq!(bytes.len(), HEADER_LEN + NAME_LEN);
        assert_eq!(bytes[..8], Method::Connect.header().bytes());
        assert_eq!(&bytes[8..12], b"echo");
        assert_eq!(bytes[12..], [0; 12]);
        assert_eq!(Connect::read(Reader::new(&bytes[HEADER_LEN..])), Ok(c));
    }

    #[test]
    fn connect_refuses_a_bad_name() {
        let body = |field: &[u8]| Connect::read(Reader::new(field));
        let mut inside = [0; NAME_LEN];
        inside[..2].copy_from_slice(b"ec");
        inside[3] = b'o';
        assert_eq!(body(&inside), Err(Status::BadSize), "a zero inside");
        assert_eq!(body(&[0; NAME_LEN]), Err(Status::BadSize), "empty");
        assert_eq!(
            body(&[b'a'; NAME_LEN + 1]),
            Err(Status::BadSize),
            "17 bytes"
        );
        assert_eq!(body(&[b'a'; NAME_LEN - 1]), Err(Status::BadSize), "cut");
        assert_eq!(Name::new(&[b'a'; NAME_LEN + 1]), Err(Status::BadSize));
    }

    fn record(n: &str, state: State) -> Record {
        Record {
            name: Name::new(n.as_bytes()).unwrap(),
            state,
            priority: 40,
            ceiling: 41,
            client: false,
            failures: 3,
            restarts: 0x0102_0304,
            live: 5,
            retired: 6,
            limit: 16,
            quota_pages: 20,
            used_pages: 19,
        }
    }

    #[test]
    fn list_request_and_reply_round_trip() {
        let request = ListRequest { first: 0x0908 };
        let mut w = Writer::new();
        request.write(&mut w).unwrap();
        assert_eq!(w.as_bytes()[..8], Method::List.header().bytes());
        assert_eq!(w.as_bytes()[8..], [8, 9, 0, 0, 0, 0, 0, 0]);
        let body = Reader::new(&w.as_bytes()[HEADER_LEN..]);
        assert_eq!(ListRequest::read(body), Ok(request));
        let mut dirty = w.as_bytes()[HEADER_LEN..].to_vec();
        dirty[7] = 1;
        assert_eq!(ListRequest::read(Reader::new(&dirty)), Err(Status::BadSize));
        let mut reply = ListReply::new(10);
        for state in State::ALL {
            reply.push(record("sink", state)).unwrap();
        }
        assert!(reply.push(record("extra", State::Running)).is_err());
        let mut w = Writer::new();
        reply.write(&mut w).unwrap();
        let bytes = w.as_bytes();
        assert_eq!(bytes.len(), LIST_FIXED + LIST_PAGE * RECORD_LEN);
        assert_eq!(bytes[..8], [0, 0, 0, 0, 8, 0, 10, 0]);
        let first = &bytes[LIST_FIXED..LIST_FIXED + RECORD_LEN];
        assert_eq!(&first[..4], b"sink");
        assert_eq!(first[16..24], [0, 40, 41, 0, 3, 0, 0, 0]);
        assert_eq!(first[24..28], [4, 3, 2, 1]);
        assert_eq!(first[44..48], [19, 0, 0, 0]);
        assert_eq!(ListReply::read(bytes), Ok(reply));
        let read = ListReply::read(bytes).unwrap();
        let states: Vec<State> = read.records().map(|r| r.state).collect();
        assert_eq!(states, State::ALL);
        // An empty page, past the last record.
        let mut w = Writer::new();
        ListReply::new(10).write(&mut w).unwrap();
        assert_eq!(ListReply::read(w.as_bytes()).map(|r| r.len()), Ok(0));
        // A kind other than 0 and 1, and a state past the table.
        let mut client = bytes.to_vec();
        client[LIST_FIXED + 19] = 1;
        let read = ListReply::read(&client).unwrap();
        assert!(read.records().next().unwrap().client);
        client[LIST_FIXED + 19] = 2;
        assert_eq!(ListReply::read(&client), Err(Status::BadSize));
        let mut state = bytes.to_vec();
        state[LIST_FIXED + 16] = 8;
        assert_eq!(ListReply::read(&state), Err(Status::BadSize));
        // Bytes 21..24 of a record are zero.
        let mut dirty = bytes.to_vec();
        dirty[LIST_FIXED + 23] = 1;
        assert_eq!(ListReply::read(&dirty), Err(Status::BadSize));
    }

    #[test]
    fn list_reply_refuses_a_count_past_its_bytes() {
        let mut reply = ListReply::new(3);
        reply.push(record("echo", State::Running)).unwrap();
        reply.push(record("slow", State::Starting)).unwrap();
        let mut w = Writer::new();
        reply.write(&mut w).unwrap();
        let mut bytes = w.as_bytes().to_vec();
        assert_eq!(ListReply::read(&bytes), Ok(reply));
        // Three records said, two came.
        bytes[4] = 3;
        assert_eq!(ListReply::read(&bytes), Err(Status::BadSize));
        // One said, two came.
        bytes[4] = 1;
        assert_eq!(ListReply::read(&bytes), Err(Status::BadSize));
        // Nine records, past a page, with the bytes of nine.
        bytes[4] = 9;
        bytes.resize(LIST_FIXED + 9 * RECORD_LEN, 0);
        for i in 2..9 {
            let at = LIST_FIXED + i * RECORD_LEN;
            bytes.copy_within(LIST_FIXED..LIST_FIXED + RECORD_LEN, at);
        }
        assert_eq!(ListReply::read(&bytes), Err(Status::BadSize));
        // A refusal is no page.
        let refused = proto_wire::reply(Status::Kernel(abi::Error::AccessDenied));
        assert_eq!(ListReply::read(&refused), Err(Status::BadSize));
    }

    #[test]
    fn stats_reply_round_trips() {
        let stats = Stats {
            kernel: KernelStats::from_words([1, 2, 3, 4, 5, 6, 7, 8, 9]),
            job: Some((Work::Kill, 5)),
            worker_priority: 33,
            worker_effective: 34,
            worker_state: 1,
            pending: 2,
            begun: true,
            free_pages: 0x1_0000_0001,
            labels: 77,
        };
        let mut w = Writer::new();
        stats.write(&mut w).unwrap();
        let bytes = w.as_bytes();
        assert_eq!(bytes.len(), STATS_LEN);
        assert_eq!(bytes[..8], [0; 8]);
        assert_eq!(bytes[8..16], 1u64.to_le_bytes());
        assert_eq!(bytes[64..72], 8u64.to_le_bytes());
        assert_eq!(bytes[72..80], 9u64.to_le_bytes());
        assert_eq!(bytes[80..88], [3, 6, 33, 34, 1, 2, 1, 0]);
        assert_eq!(bytes[88..96], 0x1_0000_0001u64.to_le_bytes());
        assert_eq!(bytes[96..104], 77u64.to_le_bytes());
        assert_eq!(Stats::read(bytes), Ok(stats));
        let idle = Stats {
            job: None,
            begun: false,
            ..stats
        };
        let mut w = Writer::new();
        idle.write(&mut w).unwrap();
        assert_eq!(w.as_bytes()[80..82], [0, 0]);
        assert_eq!(Stats::read(w.as_bytes()), Ok(idle));
        // A work without its record, a record without its work, a work
        // past the five, and a byte that must be zero.
        for (at, byte) in [(81, 0), (80, 0), (80, 6), (86, 2), (87, 1), (4, 1)] {
            let mut bad = bytes.to_vec();
            bad[at] = byte;
            assert_eq!(Stats::read(&bad), Err(Status::BadSize), "byte {at}");
        }
        assert_eq!(Stats::read(&bytes[..STATS_LEN - 1]), Err(Status::BadSize));
        let far = Stats {
            job: Some((Work::Load, 255)),
            ..stats
        };
        assert_eq!(far.write(&mut Writer::new()), Err(Status::BadSize));
    }

    /// The line of the roots is written as the process service reads it, and the grants skip it.
    #[test]
    fn the_line_of_roots_round_trips_and_the_grants_skip_it() {
        let mut buf = [0; ROOTS_LINE_MAX];
        for mask in [0, 1, 0b101_0010, 0b111_1111, 1 << 6] {
            let n = write_roots(mask, &mut buf);
            assert!(n <= ROOTS_LINE_MAX && buf[n - 1] == b'\n');
            assert_eq!(roots_mask(&buf[..n]), Some(mask), "{mask:b}");
            assert_eq!(Grants::parse(&buf[..n]).unwrap().len, 0);
        }
        // A line among the grants, in any place.
        let own = b"grant a program=/bin/a under=x memory=64M places=1 depth=1\nroots=4,6\n";
        assert_eq!(roots_mask(own), Some(0b101_0000));
        assert_eq!(Grants::parse(own).unwrap().len, 1);
        // No line, a word that is no number, a number past the mask.
        assert_eq!(roots_mask(b""), None);
        assert_eq!(roots_mask(b"grant a\n"), None);
        assert_eq!(roots_mask(b"roots=4,x\n"), None);
        assert_eq!(roots_mask(b"roots=40\n"), None);
    }

    #[test]
    fn service_args_round_trip() {
        let own = [0xE7; OWN_ARGS_MAX];
        let args = ServiceArgs {
            period_ns: 20_000_000,
            deadline_ns: 100_000_000,
            instance: 7,
            phase_us: 31_250,
            own: &own,
        };
        let mut w = Writer::new();
        args.write(&mut w).unwrap();
        let bytes = w.as_bytes();
        assert_eq!(bytes.len(), SERVICE_ARGS_FIXED + OWN_ARGS_MAX);
        assert_eq!(bytes[..8], 20_000_000u64.to_le_bytes());
        assert_eq!(bytes[8..16], 100_000_000u64.to_le_bytes());
        assert_eq!(bytes[16..20], 7u32.to_le_bytes());
        assert_eq!(bytes[20..24], 31_250u32.to_le_bytes());
        assert_eq!(ServiceArgs::read(bytes), Ok(args));
        // A client: both numbers 0, and no arguments of its own.
        let client = ServiceArgs {
            period_ns: 0,
            deadline_ns: 0,
            instance: 0,
            phase_us: 0,
            own: &[],
        };
        let mut w = Writer::new();
        client.write(&mut w).unwrap();
        assert_eq!(w.as_bytes(), [0; SERVICE_ARGS_FIXED]);
        assert_eq!(ServiceArgs::read(w.as_bytes()), Ok(client));
        assert_eq!(ServiceArgs::read(&[0; 23]), Err(Status::BadSize));
        // They fit the start data of a program (rt::startup::ARGS_MAX).
        assert_eq!(SERVICE_ARGS_FIXED + OWN_ARGS_MAX, 256);
    }

    #[test]
    fn consecutive_instances_have_distinct_epochs_that_are_never_0() {
        assert_eq!(instance_epoch(0), 1);
        assert_eq!(instance_epoch(1), 2);
        assert_eq!(instance_epoch(0xFFFE), 0xFFFF);
        assert_eq!(instance_epoch(0xFFFF), 1);
        assert_eq!(instance_epoch(u32::MAX), (u32::MAX % 0xFFFF) as u16 + 1);
        for i in 0..200_000u32 {
            assert_ne!(instance_epoch(i), 0);
            assert_ne!(instance_epoch(i), instance_epoch(i + 1));
        }
    }

    const VZ: &[u8] =
        b"grant nginx-fast program=/bin/nginx-fast under=ash-launcher memory=768M places=2 depth=1\n";
    const BIG: &[u8] =
        b"grant map-big program=/bin/procs-child under=posix-procs memory=256M places=2 depth=2\n";

    #[test]
    fn the_lines_of_the_tables_are_read() {
        let g = Grants::parse(VZ).unwrap();
        assert_eq!(g.len, 1);
        let line = g.lines()[0];
        assert_eq!(line.name(), b"nginx-fast");
        assert_eq!(line.program(), b"/bin/nginx-fast");
        assert_eq!(line.under(), b"ash-launcher");
        assert_eq!((line.pages, line.places, line.depth), (196_608, 2, 1));
        assert_eq!(g.find(b"/bin/nginx-fast"), Some(0));
        assert_eq!(g.find(b"/tmp/nginx-fast"), None);
        assert_eq!(g.find(b"nginx-fast"), None);
        assert_eq!(g.find(b""), None);
        assert_eq!(Grants::parse(BIG).unwrap().lines()[0].pages, 65_536);
        assert_eq!(Grants::parse(BIG).unwrap().pages_total(), 131_072);
        let mut two = VZ.to_vec();
        two.extend_from_slice(b"# a comment\n\n");
        two.extend_from_slice(BIG);
        let g = Grants::parse(&two).unwrap();
        assert_eq!(g.len, 2);
        assert_eq!(g.find(b"/bin/procs-child"), Some(1));
        assert_eq!(Grants::parse(b"").unwrap().len, 0);
        assert_eq!(Grants::parse(&[0; 40]).unwrap().len, 0);
    }

    #[test]
    fn a_line_at_fault_refuses_every_line() {
        let ok = core::str::from_utf8(VZ).unwrap().trim_end().to_owned();
        for bad in [
            ok.replace("grant ", "gift "),
            ok.replace("program=/bin/nginx-fast", "program=bin/nginx-fast"),
            ok.replace("/bin/nginx-fast", "/bin/../nginx-fast"),
            ok.replace("/bin/nginx-fast", "/bin/./nginx-fast"),
            ok.replace("/bin/nginx-fast", "/bin//nginx-fast"),
            ok.replace("/bin/nginx-fast", &format!("/{}", "x".repeat(63))),
            ok.replace("memory=768M", "memory=768"),
            ok.replace("memory=768M", "memory=32M"),
            ok.replace("memory=768M", "memory=1025K"),
            ok.replace("places=2", "places=0"),
            ok.replace("places=2", "places=9"),
            ok.replace("depth=1", "depth=0"),
            ok.replace("depth=1", "depth=5"),
            ok.replace(" depth=1", ""),
            ok.replace("depth=1", "depth=1 depth=1"),
            ok.replace("depth=1", "colour=1"),
            ok.replace("places=2", "places=+2"),
            ok.replace("memory=768M", "memory=+768M"),
            ok.replace("depth=1", "depth=+1"),
            ok.replace("grant nginx-fast", "grant Nginx"),
            ok.replace("under=ash-launcher", "under="),
        ] {
            let mut lines = bad.into_bytes();
            lines.push(b'\n');
            lines.extend_from_slice(BIG);
            assert_eq!(Grants::parse(&lines), Err(GrantsError(1)), "{lines:?}");
        }
        // The line at fault is numbered, the good lines before it too.
        let mut lines = BIG.to_vec();
        lines.extend_from_slice(b"grant x program=/x\n");
        assert_eq!(Grants::parse(&lines), Err(GrantsError(2)));
        // A fifth grant and a name used twice.
        let mut five = Vec::new();
        for n in 0..5 {
            five.extend_from_slice(
                format!("grant g{n} program=/bin/g{n} under=u memory=64M places=1 depth=1\n")
                    .as_bytes(),
            );
        }
        assert_eq!(Grants::parse(&five), Err(GrantsError(5)));
        let mut twice = BIG.to_vec();
        twice.extend_from_slice(BIG);
        assert_eq!(Grants::parse(&twice), Err(GrantsError(2)));
        // Two lines with one path: the second would never be found.
        let mut same_path = BIG.to_vec();
        same_path.extend_from_slice(
            b"grant other program=/bin/procs-child under=u memory=64M places=1 depth=1\n",
        );
        assert_eq!(Grants::parse(&same_path), Err(GrantsError(2)));
    }

    #[test]
    fn two_lines_fit_the_own_arguments_of_a_service() {
        assert!(VZ.len() + BIG.len() <= OWN_ARGS_MAX);
    }

    #[test]
    fn service_args_refuse_long_own_args() {
        let own = [1; OWN_ARGS_MAX + 1];
        let args = ServiceArgs {
            period_ns: 1,
            deadline_ns: 3,
            instance: 0,
            phase_us: 0,
            own: &own,
        };
        assert_eq!(args.write(&mut Writer::new()), Err(Status::BadSize));
        let mut bytes = vec![0; SERVICE_ARGS_FIXED];
        bytes.extend_from_slice(&own);
        assert_eq!(ServiceArgs::read(&bytes), Err(Status::BadSize));
        assert!(ServiceArgs::read(&bytes[..bytes.len() - 1]).is_ok());
    }

    #[test]
    fn the_budget_bodies_keep_their_fields_and_refuse_flags_and_reserved_words() {
        let ask = BudgetAsk {
            cpu: 2,
            low: 7,
            max_repl: 3,
            flags: 0,
            replace: 9,
            reserved: 0,
            c_ns: 1_000_000,
            t_ns: 10_000_000,
        };
        let mut w = Writer::new();
        ask.write(&mut w).unwrap();
        assert_eq!(w.as_bytes().len(), BudgetAsk::LEN);
        let mut r = Reader::new(w.as_bytes());
        assert_eq!(BudgetAsk::read(&mut r), Ok(ask));
        assert_eq!(r.finish(), Ok(()));
        assert_eq!(
            BudgetAsk::read(&mut Reader::new(&w.as_bytes()[..BudgetAsk::LEN - 1])),
            Err(Status::BadSize)
        );
        let invalid = Status::Kernel(abi::Error::InvalidArgs);
        for (flags, reserved) in [(1, 0), (0, 1)] {
            let mut w = Writer::new();
            BudgetAsk {
                flags,
                reserved,
                ..ask
            }
            .write(&mut w)
            .unwrap();
            assert_eq!(
                BudgetAsk::read(&mut Reader::new(w.as_bytes())),
                Err(invalid)
            );
        }
        let release = BudgetRelease {
            id: 4,
            flags: 0,
            reserved: 0,
        };
        let mut w = Writer::new();
        release.write(&mut w).unwrap();
        assert_eq!(w.as_bytes().len(), BudgetRelease::LEN);
        assert_eq!(
            BudgetRelease::read(&mut Reader::new(w.as_bytes())),
            Ok(release)
        );
        assert!(BudgetRelease::read(&mut Reader::new(&w.as_bytes()[..11])).is_err());
        for (flags, reserved) in [(1, 0), (0, 1)] {
            let mut w = Writer::new();
            BudgetRelease {
                id: 4,
                flags,
                reserved,
            }
            .write(&mut w)
            .unwrap();
            assert_eq!(
                BudgetRelease::read(&mut Reader::new(w.as_bytes())),
                Err(invalid)
            );
            let mut w = Writer::new();
            BudgetSharesAsk {
                first: 0,
                flags,
                reserved,
                count: 8,
            }
            .write(&mut w)
            .unwrap();
            assert_eq!(
                BudgetSharesAsk::read(&mut Reader::new(w.as_bytes())),
                Err(invalid)
            );
            let mut w = Writer::new();
            BudgetSharesHead {
                flags,
                reserved,
                cpus: 0,
                count: 0,
            }
            .write(&mut w)
            .unwrap();
            assert_eq!(
                BudgetSharesHead::read(&mut Reader::new(w.as_bytes())),
                Err(invalid)
            );
        }
        let ask = BudgetSharesAsk {
            first: 2,
            flags: 0,
            reserved: 0,
            count: 6,
        };
        let mut w = Writer::new();
        ask.write(&mut w).unwrap();
        assert_eq!(w.as_bytes().len(), BudgetSharesAsk::LEN);
        assert_eq!(
            BudgetSharesAsk::read(&mut Reader::new(w.as_bytes())),
            Ok(ask)
        );
        let head = BudgetSharesHead {
            flags: 0,
            reserved: 0,
            cpus: 4,
            count: 4,
        };
        let mut w = Writer::new();
        head.write(&mut w).unwrap();
        assert_eq!(w.as_bytes().len(), BudgetSharesHead::LEN);
        assert_eq!(
            BudgetSharesHead::read(&mut Reader::new(w.as_bytes())),
            Ok(head)
        );
        let mut w = Writer::new();
        BudgetSharesHead {
            count: BUDGET_SHARES_MAX + 1,
            ..head
        }
        .write(&mut w)
        .unwrap();
        assert_eq!(
            BudgetSharesHead::read(&mut Reader::new(w.as_bytes())),
            Err(invalid)
        );
        let share = BudgetShare {
            total_ppm: 500_000,
            used_ppm: 1,
        };
        let mut w = Writer::new();
        share.write(&mut w).unwrap();
        assert_eq!(w.as_bytes().len(), BudgetShare::LEN);
        assert_eq!(BudgetShare::read(&mut Reader::new(w.as_bytes())), Ok(share));
        assert_eq!((BUDGET_ASK, BUDGET_RELEASE, BUDGET_SHARES), (1, 2, 3));
    }

    #[test]
    fn shutdown_body_round_trips_and_refuses_what_is_off_the_rules() {
        let ask = ShutdownAsk {
            kind: SHUTDOWN_RESET,
            flags: 0,
        };
        let mut w = Writer::new();
        ask.write(&mut w).unwrap();
        assert_eq!(w.as_bytes().len(), ShutdownAsk::LEN);
        assert_eq!(ShutdownAsk::read(&mut Reader::new(w.as_bytes())), Ok(ask));
        assert!(ShutdownAsk::read(&mut Reader::new(&w.as_bytes()[..7])).is_err());
        let invalid = Err(Status::Kernel(abi::Error::InvalidArgs));
        for (kind, flags) in [(2, 0), (0, 1)] {
            let mut w = Writer::new();
            ShutdownAsk { kind, flags }.write(&mut w).unwrap();
            assert_eq!(ShutdownAsk::read(&mut Reader::new(w.as_bytes())), invalid);
        }
        assert_eq!((SHUTDOWN_OFF, SHUTDOWN_RESET), (0, 1));
    }

    #[test]
    fn the_stop_notice_asks_for_a_stop_by_any_bit_but_client_gone() {
        assert!(wants_stop(1));
        assert!(wants_stop(abi::CLIENT_GONE | 1));
        assert!(!wants_stop(abi::CLIENT_GONE));
        assert!(!wants_stop(0));
    }

    #[test]
    fn the_probe_bit_nudges_and_stops_nothing() {
        assert!(wants_probe(PROBE_BIT));
        assert!(wants_probe(abi::CLIENT_GONE | PROBE_BIT));
        assert!(!wants_stop(PROBE_BIT));
        assert!(!wants_stop(abi::CLIENT_GONE | PROBE_BIT));
        assert!(!wants_probe(1));
        assert!(!wants_probe(abi::CLIENT_GONE));
        // Together with the stop bit the stop is asked, and the probe is there too.
        assert!(wants_stop(1 | PROBE_BIT) && wants_probe(1 | PROBE_BIT));
        // The stop notice init sends today (one notify with bit 0) is no probe.
        assert_ne!(PROBE_BIT, 1);
    }

    #[test]
    fn the_stop_notice_label_is_apart_from_the_other_labels() {
        // The marks of the protocols sit in bits 59 to 63 and the binding
        // labels in bit 61; the count of init's labels from 1 never reaches
        // bit 58 in practice.
        assert_eq!(STOP_NOTICE >> 59, 0);
        assert_ne!(STOP_NOTICE & (1 << 58), 0);
        assert_ne!(STOP_NOTICE & BINDING_LABEL, BINDING_LABEL);
        assert!(STOP_NOTICE > u64::from(u32::MAX));
    }

    #[test]
    fn method_numbers_are_fixed() {
        let numbers = Method::ALL.map(Method::number);
        assert_eq!(numbers, [1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13, 14]);
        for m in Method::ALL {
            assert_eq!(Method::from_number(m.number()), Some(m));
            assert_eq!(m.header(), Header::new(m.number(), VERSION));
        }
        assert_eq!(Method::from_number(0), None);
        assert_eq!(Method::from_number(10), None);
        assert_eq!(Method::from_number(12), Some(Method::Ready));
        assert_eq!(Method::from_number(13), Some(Method::Budget));
        assert_eq!(Method::from_number(14), Some(Method::Shutdown));
        assert_eq!(Method::from_number(15), None);
        assert_eq!(Method::Ready.header().bytes(), [12, 0, 3, 0, 0, 0, 0, 0]);
        assert_eq!(VERSION, 3);
        assert_eq!(Method::Start.header().bytes(), [1, 0, 3, 0, 0, 0, 0, 0]);
        assert_eq!(START_PIECE_MAX, 952);
    }
}
