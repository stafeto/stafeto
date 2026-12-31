// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The protocol of the loader (spec 2, 3.2): a small program of the boot
//! image that the process service maps into a new POSIX process, in the
//! region from LOADER_BASE, and starts there. The loader makes its own
//! start channel C, and the parent gets a copy of it with SEND and label
//! 1; the service gets one with NOTIFY and label 2, through which it says
//! "the record is ready". Through C, label 1, version VERSION:
//!
//! - Start: body the length of the block u32 and one handle, a memory
//!   object with MAP_READ that holds the block (`Block`) from its first
//!   byte. The loader copies the block into the new process and only then
//!   checks it; reply its status, BAD_SIZE for a block out of the layout
//!   or a second Start.
//! - Go: no body. The loader opens the program's file through the session
//!   of the loaders (proto_fs OpenExec), reads it and makes its segments,
//!   stack and start area, all paid by the new process; reply 0 for "the
//!   image is ready", or one of the codes below.
//! - Handles: body the slot of each handle u32 (`Slot::Files`, `Clock`,
//!   `Driver`, `Pipes`, `Terminal`, `Entropy`, each once over all Handles) and as many
//!   handles, sessions with SEND, before Go for spawn and after Go for
//!   exec or fork; reply its status. One message takes abi::MESSAGE_HANDLES
//!   handles at most: additional sessions go in a second Handles.
//! - HandlesDone: empty body and no handles, once after all Handles,
//!   including an empty bundle. It checks every required slot before
//!   Commit. Later Handles or HandlesDone are refused. Early Handles
//!   require HandlesDone before Go. The process service hears Ready once
//!   both Go and HandlesDone succeeded, before the parent's final reply.
//! - Fork, in place of Start (spec 2, 3.2; 5d): body `Fork`, the copy of
//!   the parent's memory the loader makes for a `fork`; reply its status,
//!   required_mask declares the original layer's session slots before Go
//!   or HandlesDone. BAD_SIZE for a bit outside Slot::GIVEN, past
//!   REGIONS_MAX regions or a second Fork or Start.
//! - Regions, after Fork: body an entry (`Region`, REGION bytes) for each
//!   of its handles, one to four memory objects of the parent's memory map
//!   with MAP_READ, each at least the entry's pages long; the loader takes
//!   an entry only inside the layout of a program (`room_of`) and apart
//!   from those it has; reply its status. Go after Fork copies every
//!   region into objects of the new process, which pays for them, at the
//!   parent's addresses with the parent's access, adjacent writable ones
//!   in one object (`groups`), once the regions are all there and
//!   `check_fork` holds; reply 0 for "the copy is ready", NO_MEMORY or
//!   BAD_SIZE.
//!
//! The loader trusts no handle of C for its own requests: its session with
//! the process service, the session of the loaders and its identity come
//! from the service. Once "the record is ready" came through label 2 it
//! asks the service for the program's sessions (proto_process Take),
//! writes the start area (`Start`), closes everything that was its own,
//! unmaps its data and stack and jumps to the program's entry with x0 =
//! START_AREA. The program's start (posix-crt) reads the area. The end of
//! a copy writes the transfer (`write_transfer`) at the address Fork named
//! and jumps to Fork's `pc` with its `sp` and x0 = 0.
//!
//! The conditions of OpenExec (spec 2, 3.2), which the code names O1 to
//! O8: O1 only the loaders' session and a loader's identity open; O2 the
//! loader takes its own handles from the service alone; O3 the file
//! service resolves, checks and opens in one step; O4 SetId lives in the
//! loader's place and goes with the attempt; O5 a loader's identity
//! proves something only until SpawnCommit; O6 the loader closes all of
//! its own before the jump; O7 a set-ID program starts in the secure mode;
//! O8 writable files (step 5g) keep the opened node.

#![cfg_attr(not(test), no_std)]

use core::ops::Range;
use proto_wire::{Header, Reader, Status};

pub const VERSION: u16 = 11;

/// The region of the loader: 16 MiB under the top of a process's lower
/// half (spec 2, 3.2), which no program's segment may take.
pub const LOADER_BASE: u64 = (1 << 48) - (16 << 20);
pub const LOADER_END: u64 = 1 << 48;
/// The pages of the stack of the loader, above its data (spec 2, 3.12.4): the
/// service maps them and the loader's `stack-depth` report measures them.
pub const LOADER_STACK_PAGES: u64 = 5;
/// The pages a program's segments may take: below the fixed addresses of
/// the POSIX layer (its buffers of the threads from 0x200_0000, the page of
/// the record, the clock's pages, the heap), the start area and the stack.
pub const PROGRAM_ROOM: Range<u64> = 0x1000..0x0200_0000;
/// Where libc.so lies, always (spec 2, 3.12.3): one build for one address,
/// so that its relocations are the same in every process.
pub const LIBRARY_BASE: u64 = 0x0400_0000;
/// The pages the three segments of libc.so may take.
pub const LIBRARY_ROOM: Range<u64> = 0x0400_0000..0x0800_0000;
/// The file the loader maps as the library of a dynamic program.
pub const LIBRARY_PATH: &[u8] = b"/lib/libc.so";
/// The only interpreter a dynamic program names (`PT_INTERP`, without its
/// NUL); the loader itself plays it.
pub const INTERP: &[u8] = b"/lib/ld.so";
/// The program's main stack: right under abi::INIT_STACK_TOP, with the
/// guard page below it unmapped. A file that asks for no size gets
/// STACK_SIZE, 1 MiB.
pub const STACK_SIZE: u64 = 1024 * 1024;
/// The least a program's main stack holds, and the top part of it that has
/// its frames at the start (STACK_HOT); the pages below take theirs at the
/// first touch.
pub const STACK_MIN: u64 = 64 * 1024;
pub const STACK_HOT: u64 = STACK_MIN;
/// The most a program may ask for its main stack (`PT_GNU_STACK`).
pub const STACK_MAX: u64 = 8 * 1024 * 1024;

/// The size of the main stack of a program whose file asks for `asked`
/// bytes (0 for none): STACK_SIZE for none, else `asked` in whole pages,
/// at least STACK_MIN and at most STACK_MAX.
pub const fn stack_size(asked: u64) -> u64 {
    if asked == 0 {
        return STACK_SIZE;
    }
    let asked = asked.next_multiple_of(4096);
    if asked < STACK_MIN {
        STACK_MIN
    } else if asked > STACK_MAX {
        STACK_MAX
    } else {
        asked
    }
}

/// The bytes of a main stack of `size` bytes that have their frames at the
/// start: the top STACK_HOT, or all of a smaller stack. A stack bigger than
/// this is a lazy object.
pub const fn stack_hot(size: u64) -> u64 {
    if size < STACK_HOT { size } else { STACK_HOT }
}
/// The start area (`Start`), which the loader makes and fills.
pub const START_AREA: u64 = 0xF000_0000;
/// The bit of the word of `Names::File` that marks a description the layered root opened
/// (`posix_fs::layer::MARK_WORD`, which `posix-crt` holds equal to this).
pub const FILE_LAYERED: u32 = 1 << 30;
/// The most bytes of the start area: the area itself and the copy of the
/// block the loader made it from.
pub const AREA_MAX: u64 = 0x4_0000;
/// {ARG_MAX}: the bytes of the strings of `argv` and `envp` with their NULs
/// and of their pointers with the two NULLs (E2BIG past it).
pub const ARG_MAX: usize = 128 * 1024;
/// The longest path a block carries, without its NUL (proto_fs::MAX_PATH).
pub const PATH_MAX: usize = 511;
/// The most bytes of a block: the header, the path, the current directory
/// and the strings.
pub const BLOCK_MAX: usize = HEADER + 2 * PATH_MAX + DESCRIPTORS * DESCRIPTOR + ARG_MAX;
/// The descriptors a block carries at most, and the bytes of each: the
/// number u32, what it names u32 (`Names`) and the service's number of its
/// open description u32.
pub const DESCRIPTORS: usize = 64;
/// The numbers a descriptor of a block may have: below the layer's table
/// (`posix_fs::OPEN_MAX`), 1 024.
pub const FD_MAX: usize = 1024;
pub const DESCRIPTOR: usize = 28;

/// What a descriptor of a block names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Names {
    Input,
    Output,
    Error,
    /// The open description of this number in the session of the RAM file
    /// service the child gets (Clone shares it). The numbers have eleven bits;
    /// bit 30 (`FILE_LAYERED`) is the POSIX layer's own mark: the description
    /// was opened through the layer service (a lower file of the layered root),
    /// and the new image reports the root's `st_dev` for it. The loader passes
    /// the word as it is and the process and file services never see it.
    File(u32),
    /// The end of a pipe of this number in the session of the pipe
    /// service the child gets, which holds it (5e). The loader takes the
    /// kind only with a session in the slot Pipes.
    Pipe(u32),
    /// The socket description of this number in the session of the network
    /// service the child gets, which holds it. The loader takes the kind
    /// only with a session in the slot Net. `stream` tells a stream socket
    /// from a datagram socket.
    Net {
        description: u32,
        stream: bool,
    },
    /// The open description of this number of the data file service in the session the child gets
    /// in the slot Data, which holds it; `directory` tells a directory from a file. The loader takes
    /// the kind only with a session in the slot Data.
    Data {
        handle: u32,
        directory: bool,
    },
    /// The terminal of this number of the terminal service, which the
    /// child's session in the slot Terminal serves (5f); the loader takes
    /// the kind only with that session.
    Terminal(u32),
    /// The open description of this number of a random device (5e'), in
    /// the same session of the RAM file service as `File`; the child's
    /// layer serves its reads from its own generator.
    Random(u32),
    /// A terminal action's temporary token; the loader replaces every
    /// alias before writing the start area. Never a service description.
    PendingTerminal(u32),
    Fifo {
        packed: u32,
        ram_generation: u64,
        pipe_generation: u64,
    },
    /// A file or directory of `/proc` (the layer's `procfs`): the number of
    /// its node, the PID the node belongs to and the offset; the new image
    /// makes the description again, with the text of the moment.
    Proc {
        node: u32,
        pid: u32,
        offset: u32,
    },
    /// The open description of this number of the layer service (`proto_fs` names) in the session
    /// the child gets in the slot Layer, which holds it; `directory` tells a directory from a
    /// file. The loader takes the kind only with a session in the slot Layer.
    Layer {
        handle: u32,
        directory: bool,
    },
    /// A timerfd of the layer (`posix_abi::timerfd`), which no service holds: the new image makes
    /// it again. `word` is the clock in its low byte (`TIMERFD_REALTIME`, `TIMERFD_MONOTONIC`)
    /// with `TIMERFD_NONBLOCK`, `TIMERFD_ARMED` and `TIMERFD_CALENDAR`; `deadline` is the next
    /// expiration in nanoseconds of the monotonic counter, which goes on across the exec, or,
    /// with `TIMERFD_CALENDAR`, of CLOCK_REALTIME since 1970, and `period` the
    /// interval (0 for none). A timer that is not armed carries 0 and 0. The count of expirations
    /// is not carried: it is the number of deadlines the counter has passed.
    Timerfd {
        word: u32,
        deadline: u64,
        period: u64,
    },
    /// A signalfd of the layer (`posix_abi::signalfd`), which no service holds: the new image
    /// makes it again. `word` is `SIGNALFD_NONBLOCK` or 0; `mask` the signals it reads, as the
    /// layer's sets are (bit n - 1 for signal n), never SIGKILL or SIGSTOP. The signals pending
    /// for the thread that calls the exec travel elsewhere in the block.
    Signalfd {
        word: u32,
        mask: u64,
    },
}

/// The bit of the word of `Names::Signalfd`: the descriptor is non-blocking.
pub const SIGNALFD_NONBLOCK: u32 = 1;
/// The signals no signalfd carries (SIGKILL and SIGSTOP, bits 8 and 18 of a set).
const SIGNALFD_UNREADABLE: u64 = 1 << 8 | 1 << 18;

/// The bits of the word of `Names::Timerfd`: the clock of the timer in the low byte.
pub const TIMERFD_REALTIME: u32 = 0;
pub const TIMERFD_MONOTONIC: u32 = 1;
pub const TIMERFD_CLOCK_MASK: u32 = 0xff;
pub const TIMERFD_NONBLOCK: u32 = 1 << 8;
pub const TIMERFD_ARMED: u32 = 1 << 9;
/// The deadline of an armed timer of CLOCK_REALTIME is a time of the calendar.
pub const TIMERFD_CALENDAR: u32 = 1 << 10;

/// A descriptor the child starts with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Descriptor {
    pub fd: u32,
    pub names: Names,
}

impl Descriptor {
    fn bytes(&self) -> [u8; DESCRIPTOR] {
        let (kind, file, ram_generation, pipe_generation) = match self.names {
            Names::Input => (0, 0, 0, 0),
            Names::Output => (1, 0, 0, 0),
            Names::Error => (2, 0, 0, 0),
            Names::File(n) => (3, n, 0, 0),
            Names::Pipe(n) => (4, n, 0, 0),
            Names::Net {
                description,
                stream,
            } => (10, description, u64::from(stream), 0),
            Names::Data { handle, directory } => (11, handle, u64::from(directory), 0),
            Names::Layer { handle, directory } => (12, handle, u64::from(directory), 0),
            Names::Terminal(n) => (5, n, 0, 0),
            Names::Random(n) => (6, n, 0, 0),
            Names::PendingTerminal(n) => (7, n, 0, 0),
            Names::Fifo {
                packed,
                ram_generation,
                pipe_generation,
            } => (8, packed, ram_generation, pipe_generation),
            Names::Proc { node, pid, offset } => {
                (9, node, u64::from(pid) | u64::from(offset) << 32, 0)
            }
            Names::Timerfd {
                word,
                deadline,
                period,
            } => (13, word, deadline, period),
            Names::Signalfd { word, mask } => (14, word, mask, 0),
        };
        let mut out = [0; DESCRIPTOR];
        out[..4].copy_from_slice(&self.fd.to_le_bytes());
        out[4..8].copy_from_slice(&u32::to_le_bytes(kind));
        out[8..12].copy_from_slice(&file.to_le_bytes());
        out[12..20].copy_from_slice(&ram_generation.to_le_bytes());
        out[20..28].copy_from_slice(&pipe_generation.to_le_bytes());
        out
    }

    /// Strictly decode one descriptor with both full FIFO generations.
    pub fn read(bytes: &[u8]) -> Option<Descriptor> {
        if bytes.len() != DESCRIPTOR {
            return None;
        }
        let word = |i: usize| u32::from_le_bytes(bytes[4 * i..4 * i + 4].try_into().unwrap());
        let fd = word(0);
        let ram_generation = u64::from_le_bytes(bytes[12..20].try_into().unwrap());
        let pipe_generation = u64::from_le_bytes(bytes[20..28].try_into().unwrap());
        if matches!(word(1), 10..=12) && ram_generation > 1 {
            return None;
        }
        if word(1) != 8
            && word(1) != 9
            && word(1) != 13
            && word(1) != 14
            && !(matches!(word(1), 10..=12) && ram_generation <= 1)
            && (ram_generation != 0 || pipe_generation != 0)
        {
            return None;
        }
        if word(1) == 9 && pipe_generation != 0 {
            return None;
        }
        let names = match (word(1), word(2)) {
            (0, 0) => Names::Input,
            (1, 0) => Names::Output,
            (2, 0) => Names::Error,
            (3, n) => Names::File(n),
            (4, n) => Names::Pipe(n),
            (10, n) => Names::Net {
                description: n,
                stream: ram_generation == 1,
            },
            (11, n) => Names::Data {
                handle: n,
                directory: ram_generation == 1,
            },
            (12, n) => Names::Layer {
                handle: n,
                directory: ram_generation == 1,
            },
            (5, n) => Names::Terminal(n),
            (6, n) => Names::Random(n),
            (7, n) if (n as usize) < TERMINAL_OPENS => Names::PendingTerminal(n),
            (8, packed)
                if packed & !proto_fs::FIFO_PACKED_MASK == 0
                    && proto_fs::is_session_number(packed & proto_fs::OPEN_FD_MASK)
                    && ram_generation != 0
                    && pipe_generation != 0 =>
            {
                Names::Fifo {
                    packed,
                    ram_generation,
                    pipe_generation,
                }
            }
            (9, node) if (1..=11).contains(&node) => Names::Proc {
                node,
                pid: ram_generation as u32,
                offset: (ram_generation >> 32) as u32,
            },
            (13, word)
                if matches!(
                    word & TIMERFD_CLOCK_MASK,
                    TIMERFD_REALTIME | TIMERFD_MONOTONIC
                ) && word
                    & !(TIMERFD_CLOCK_MASK
                        | TIMERFD_NONBLOCK
                        | TIMERFD_ARMED
                        | TIMERFD_CALENDAR)
                    == 0
                    && (word & TIMERFD_CALENDAR == 0
                        || (word & TIMERFD_CLOCK_MASK == TIMERFD_REALTIME
                            && word & TIMERFD_ARMED != 0))
                    && (word & TIMERFD_ARMED != 0
                        || (ram_generation == 0 && pipe_generation == 0)) =>
            {
                Names::Timerfd {
                    word,
                    deadline: ram_generation,
                    period: pipe_generation,
                }
            }
            (14, word)
                if word & !SIGNALFD_NONBLOCK == 0
                    && ram_generation & SIGNALFD_UNREADABLE == 0
                    && pipe_generation == 0 =>
            {
                Names::Signalfd {
                    word,
                    mask: ram_generation,
                }
            }
            _ => return None,
        };
        ((fd as usize) < FD_MAX).then_some(Descriptor { fd, names })
    }
}
/// The bytes of the header of a block.
pub const HEADER: usize = 72;

/// What an exec carries to the new image besides `argv` and `envp` ([P24-
/// EXEC], spec 2, 3.2 step 2): the signals pending for the calling thread,
/// the word of the timers that expired with no delivery yet, and the
/// absolute deadline of `alarm` by the counter (0 for none). Timers and
/// `alarm` come with step 5h: until then both are 0. A spawn carries none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Carried {
    pub pending: u64,
    pub timers: u64,
    pub alarm: u64,
}

/// The methods through C.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Method {
    Start = 1,
    Go = 2,
    Handles = 3,
    Fork = 4,
    Regions = 5,
    TerminalActions = 6,
    HandlesDone = 7,
    /// Start block plus one exact retained RAM source session for fexecve.
    StartExecFd = 8,
}

impl Method {
    pub const fn header(self) -> Header {
        Header {
            version: VERSION,
            method: self as u16,
        }
    }

    pub const fn from_number(n: u16) -> Option<Method> {
        match n {
            1 => Some(Method::Start),
            2 => Some(Method::Go),
            3 => Some(Method::Handles),
            4 => Some(Method::Fork),
            5 => Some(Method::Regions),
            6 => Some(Method::TerminalActions),
            7 => Some(Method::HandlesDone),
            8 => Some(Method::StartExecFd),
            _ => None,
        }
    }
}

/// The label of the parent's copy of C, and of the service's.
pub const PARENT: u64 = 1;
pub const SERVICE: u64 = 2;

/// The codes of a reply to Go that is no "the image is ready": ENOENT,
/// EACCES, ENOEXEC, ENOMEM, E2BIG, ENAMETOOLONG, EPERM, EIO, ENOTDIR, EAGAIN.
pub const NO_ENTRY: u32 = 600;
pub const ACCESS: u32 = 601;
pub const NOT_EXEC: u32 = 602;
pub const NO_MEMORY: u32 = 603;
pub const TOO_BIG: u32 = 604;
pub const NAME_TOO_LONG: u32 = 605;
pub const PERMISSION: u32 = 606;
pub const IO: u32 = 607;
pub const NOT_DIRECTORY: u32 = 608;
pub const NO_CONTROLLING: u32 = 609;
/// The program has a `PT_TLS` and libc.so lacks the mark of two static
/// templates (`dynlink::STATIC_TLS_MARK`): ENOEXEC.
pub const NO_STATIC_TLS: u32 = 610;
/// The RAM file service has no place for a session of the start or of the exec: EAGAIN.
pub const AGAIN: u32 = 611;

/// Terminal effects run in order through the child's verified session.
pub const TERMINAL_OPENS: usize = 32;
pub const TERMINAL_ACTIONS: usize = 64;
pub const TERMINAL_PACKET: usize = 32;
pub const TERMINAL_CLOSE: u32 = 4;
/// Access mode, O_NONBLOCK and O_NOCTTY (the layer's Linux ABI values).
pub const TERMINAL_FLAGS: u32 = 3 | 0o4000 | 0o400;
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TerminalAction {
    pub token: u32,
    /// 0 console, 1 controlling, 2 master, 3 slave, 4 close.
    pub kind: u32,
    pub number: u32,
    pub flags: u32,
}

impl TerminalAction {
    pub fn write(self, w: &mut proto_wire::Writer) -> Result<(), Status> {
        w.u32(self.token)?;
        w.u32(self.kind)?;
        w.u32(self.number)?;
        w.u32(self.flags)
    }

    pub fn read(r: &mut Reader<'_>) -> Result<Self, Status> {
        let action = Self {
            token: r.u32()?,
            kind: r.u32()?,
            number: r.u32()?,
            flags: r.u32()?,
        };
        if action.token as usize >= TERMINAL_OPENS
            || action.kind > TERMINAL_CLOSE
            || action.flags & !TERMINAL_FLAGS != 0
            || action.flags & 3 == 3
            || (action.kind != 3 && action.number != 0)
            || (action.kind == TERMINAL_CLOSE && action.flags != 0)
        {
            return Err(Status::BadSize);
        }
        Ok(action)
    }
}

/// Validation of the complete packet precedes its first effect. Tokens
/// cannot be reused, including after Close or in a later packet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TerminalPlan {
    opened: u32,
    live: u32,
    count: usize,
}

impl TerminalPlan {
    pub fn validate(&self, actions: &[TerminalAction], exported: u32) -> Result<Self, Status> {
        if actions.is_empty()
            || actions.len() > TERMINAL_PACKET
            || self.count + actions.len() > TERMINAL_ACTIONS
        {
            return Err(Status::BadSize);
        }
        let mut next = *self;
        for &action in actions {
            // The same checks protect callers building actions directly.
            let mut w = proto_wire::Writer::new();
            action.write(&mut w)?;
            TerminalAction::read(&mut Reader::new(w.as_bytes()))?;
            let bit = 1 << action.token;
            if action.kind == TERMINAL_CLOSE {
                if next.live & bit == 0 || exported & bit != 0 {
                    return Err(Status::BadSize);
                }
                next.live &= !bit;
            } else {
                if next.opened & bit != 0 {
                    return Err(Status::BadSize);
                }
                next.opened |= bit;
                next.live |= bit;
            }
            next.count += 1;
        }
        Ok(next)
    }
}

/// The handles of the start area, by their place in `Start::handles`; the
/// sessions the parent gives with Handles are Files, Clock, Driver (the
/// console's driver), Pipes (5e) Terminal (the terminal service, 5f), Entropy (5e')
/// and Display (the display service, `proto_gpu`; sub-project 3, part 3a).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Slot {
    Process = 0,
    Thread = 1,
    Posix = 2,
    PosixId = 3,
    Files = 4,
    Clock = 5,
    Driver = 6,
    Console = 7,
    /// The sessions of the Pipes, Net and Entropy slots of a set-ID program go
    /// to the root of their service, which returns a live session of the
    /// service as it is and a new clone for any other channel, so the program
    /// never takes a session a caller forged (the loader asks the process
    /// service for the roots with LoaderRoot).
    Pipes = 8,
    Terminal = 9,
    Entropy = 10,
    /// The process's session with the display service, a `Display` session
    /// (`proto_gpu`): fork and spawn give the child a CLONE of it, exec moves
    /// it. Empty in an image without the display service.
    Display = 11,
    /// The process's session with the network service, a `Net` session
    /// (`proto_net`): fork and spawn give the child a CLONE of it, exec moves
    /// it; a set-ID program keeps a genuine one with the descriptions it holds.
    /// Empty in an image without the network service.
    Net = 12,
    /// The process's session with the package service, a `Pkg` session
    /// (`proto_pkg`): fork and spawn give the child a CLONE of it, exec moves
    /// it; a set-ID program starts without it. Empty in an image without the
    /// package service.
    Packages = 13,
    /// The process's session with the data file service, a `Data` session (`proto_data`): fork and
    /// spawn give the child a CLONE of it when it holds descriptions of `/data` or a current
    /// directory there, exec moves it; a set-ID program keeps a genuine one with the descriptions it
    /// holds (the loader asks the root of the service, `ROOT_DATA`, which returns a live session as it
    /// is and nothing for any other channel). Empty in an image without the data file service and in
    /// a process that never used `/data`.
    Data = 14,
    /// The process's session with the layer service, a names session (`proto_fs` 70 to 85): fork
    /// and spawn give the child a CLONE of it when it holds descriptions of the layer service,
    /// exec moves it. Empty in an image without the layer service and in a process that never
    /// used it.
    Layer = 15,
}

/// The handles a start area names.
pub const SLOTS: usize = 16;

impl Slot {
    /// The sessions Handles brings, in their order.
    pub const GIVEN: [Slot; 11] = [
        Slot::Files,
        Slot::Clock,
        Slot::Driver,
        Slot::Pipes,
        Slot::Terminal,
        Slot::Entropy,
        Slot::Display,
        Slot::Net,
        Slot::Packages,
        Slot::Data,
        Slot::Layer,
    ];

    /// The bit of this slot in Fork's required session mask.
    pub const fn bit(self) -> u32 {
        1 << self as u32
    }

    /// Every session slot a parent may declare required for a fork.
    pub const GIVEN_MASK: u32 = {
        let mut mask = 0;
        let mut i = 0;
        while i < Self::GIVEN.len() {
            mask |= Self::GIVEN[i].bit();
            i += 1;
        }
        mask
    };

    /// The slot of a handle Handles brings: Files, Clock, Driver, Pipes or
    /// Terminal, Entropy, Display, Net, Packages or Data.
    pub const fn given(n: u32) -> Option<Slot> {
        match n {
            4 => Some(Slot::Files),
            5 => Some(Slot::Clock),
            6 => Some(Slot::Driver),
            8 => Some(Slot::Pipes),
            9 => Some(Slot::Terminal),
            10 => Some(Slot::Entropy),
            11 => Some(Slot::Display),
            12 => Some(Slot::Net),
            13 => Some(Slot::Packages),
            14 => Some(Slot::Data),
            15 => Some(Slot::Layer),
            _ => None,
        }
    }
}

/// The slots of the handles of a Handles request with `count` handles:
/// one u32 each, each a slot the parent gives (`Slot::given`) and none
/// twice; BAD_SIZE otherwise, or for more than abi::MESSAGE_HANDLES.
pub fn handle_slots(
    mut body: Reader<'_>,
    count: usize,
) -> Result<[Option<Slot>; abi::MESSAGE_HANDLES], Status> {
    let mut slots = [None; abi::MESSAGE_HANDLES];
    for i in 0..count {
        let slot = Slot::given(body.u32()?).ok_or(Status::BadSize)?;
        if slots[..i].contains(&Some(slot)) {
            return Err(Status::BadSize);
        }
        *slots.get_mut(i).ok_or(Status::BadSize)? = Some(slot);
    }
    body.finish()?;
    Ok(slots)
}

/// Why a block is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockError {
    /// Out of the layout: a field past the bytes, a count of strings that
    /// is not the count of their NULs, a path that is empty or holds a NUL,
    /// a current directory that is not absolute.
    Malformed,
    /// The strings and pointers of `argv` and `envp` pass ARG_MAX.
    TooBig,
    /// A path or the current directory longer than PATH_MAX.
    NameTooLong,
}

const MAGIC: [u8; 8] = *b"STAFSPWN";
const BLOCK_VERSION: u32 = 3;

/// The bytes of `argv` and `envp` as {ARG_MAX} counts them: their
/// strings with the NULs and a pointer for each and for the two NULLs.
pub const fn arg_size(argc: usize, envc: usize, strings: usize) -> usize {
    strings + 8 * (argc + envc + 2)
}

/// What the parent gives the loader (spec 2, 3.2): the path of the
/// program and the parent's current directory, its umask, `argv`, `envp`
/// and the descriptors the child starts with. The layout: the signature
/// `STAFSPWN`, the version u32, the length u32, the umask u32, argc u32,
/// envc u32, the length of the path u32, of the current directory u32, of
/// the strings u32, the count of descriptors u32 and 4 zero bytes; then
/// the path, the current directory (empty or absolute), the descriptors
/// (`Descriptor`, DESCRIPTOR bytes each, distinct numbers), and the
/// strings of `argv` and then `envp`, each with its NUL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Block<'a> {
    pub umask: u32,
    pub path: &'a [u8],
    pub cwd: &'a [u8],
    pub argc: usize,
    pub envc: usize,
    pub carried: Carried,
    descriptors: &'a [u8],
    strings: &'a [u8],
}

impl<'a> Block<'a> {
    /// The bytes a block of these lengths takes.
    pub const fn len(path: usize, cwd: usize, strings: usize) -> usize {
        HEADER + path + cwd + strings
    }

    /// The descriptors the child starts with.
    /// Whether the block's descriptors need a session in `slot` to mean
    /// anything: a RAM file needs Files, a pipe needs Pipes (5e), and a
    /// terminal needs Terminal (5f). A random device needs Files for its
    /// description and Entropy for reads. HandlesDone answers BAD_SIZE for a
    /// required slot left empty.
    pub fn needs(&self, slot: Slot) -> bool {
        self.descriptors().any(|d| {
            matches!(
                (slot, d.names),
                (
                    Slot::Files,
                    Names::File(_) | Names::Random(_) | Names::Fifo { .. }
                ) | (Slot::Entropy, Names::Random(_))
                    | (Slot::Pipes, Names::Pipe(_) | Names::Fifo { .. })
                    | (Slot::Net, Names::Net { .. })
                    | (Slot::Data, Names::Data { .. })
                    | (Slot::Layer, Names::Layer { .. })
                    | (
                        Slot::Terminal,
                        Names::Terminal(_) | Names::PendingTerminal(_)
                    )
            )
        })
    }

    pub fn descriptors(&self) -> impl Iterator<Item = Descriptor> + 'a {
        self.descriptors
            .as_chunks::<DESCRIPTOR>()
            .0
            .iter()
            .filter_map(|chunk| Descriptor::read(chunk))
    }

    pub fn pending_terminals(&self) -> u32 {
        self.descriptors().fold(0, |mask, d| match d.names {
            Names::PendingTerminal(token) => mask | 1 << token,
            _ => mask,
        })
    }

    /// Replace all aliases in a validated private staging copy.
    pub fn replace_terminal(
        bytes: &mut [u8],
        token: u32,
        description: u32,
    ) -> Result<(), BlockError> {
        let (at, count) = {
            let block = Block::read(bytes)?;
            (
                HEADER + block.path.len() + block.cwd.len(),
                block.descriptors.len() / DESCRIPTOR,
            )
        };
        for chunk in bytes[at..at + count * DESCRIPTOR]
            .as_chunks_mut::<DESCRIPTOR>()
            .0
            .iter_mut()
        {
            let mut descriptor = Descriptor::read(chunk).ok_or(BlockError::Malformed)?;
            if descriptor.names == Names::PendingTerminal(token) {
                descriptor.names = Names::Terminal(description);
                chunk.copy_from_slice(&descriptor.bytes());
            }
        }
        Ok(())
    }

    /// `write` with the descriptors `descriptors` (DESCRIPTORS at most).
    #[allow(clippy::too_many_arguments)]
    pub fn write_with<'s>(
        out: &mut [u8],
        path: &[u8],
        cwd: &[u8],
        umask: u32,
        argv: impl Iterator<Item = &'s [u8]> + Clone,
        envp: impl Iterator<Item = &'s [u8]> + Clone,
        descriptors: &[Descriptor],
    ) -> Result<usize, BlockError> {
        if descriptors.len() > DESCRIPTORS {
            return Err(BlockError::Malformed);
        }
        let len = Self::write(out, path, cwd, umask, argv, envp)?;
        let extra = DESCRIPTOR * descriptors.len();
        let at = HEADER + path.len() + cwd.len();
        let total = len + extra;
        let out = out.get_mut(..total).ok_or(BlockError::Malformed)?;
        out.copy_within(at..len, at + extra);
        for (i, d) in descriptors.iter().enumerate() {
            out[at + DESCRIPTOR * i..at + DESCRIPTOR * (i + 1)].copy_from_slice(&d.bytes());
        }
        out[12..16].copy_from_slice(&(total as u32).to_le_bytes());
        out[40..44].copy_from_slice(&(descriptors.len() as u32).to_le_bytes());
        Ok(total)
    }

    /// Writes the block of `path`, `cwd`, `umask`, `argv` and `envp` (each
    /// string without its NUL) into `out`; its length. TooBig past
    /// ARG_MAX, NameTooLong for a path or a current directory past
    /// PATH_MAX, Malformed for an empty path, a NUL in a string or `out`
    /// too short.
    pub fn write<'s>(
        out: &mut [u8],
        path: &[u8],
        cwd: &[u8],
        umask: u32,
        argv: impl Iterator<Item = &'s [u8]> + Clone,
        envp: impl Iterator<Item = &'s [u8]> + Clone,
    ) -> Result<usize, BlockError> {
        if path.len() > PATH_MAX || cwd.len() > PATH_MAX {
            return Err(BlockError::NameTooLong);
        }
        if path.is_empty() || path.contains(&0) || cwd.contains(&0) {
            return Err(BlockError::Malformed);
        }
        let (mut argc, mut envc, mut strings) = (0usize, 0usize, 0usize);
        for s in argv.clone() {
            argc += 1;
            strings += s.len() + 1;
        }
        for s in envp.clone() {
            envc += 1;
            strings += s.len() + 1;
        }
        if arg_size(argc, envc, strings) > ARG_MAX {
            return Err(BlockError::TooBig);
        }
        let len = Self::len(path.len(), cwd.len(), strings);
        let out = out.get_mut(..len).ok_or(BlockError::Malformed)?;
        out[..8].copy_from_slice(&MAGIC);
        out[48..HEADER].fill(0);
        let words = [
            BLOCK_VERSION,
            len as u32,
            umask,
            argc as u32,
            envc as u32,
            path.len() as u32,
            cwd.len() as u32,
            strings as u32,
            0,
            0,
        ];
        for (i, w) in words.iter().enumerate() {
            out[8 + 4 * i..12 + 4 * i].copy_from_slice(&w.to_le_bytes());
        }
        let mut at = HEADER;
        for part in [path, cwd] {
            out[at..at + part.len()].copy_from_slice(part);
            at += part.len();
        }
        for s in argv.chain(envp) {
            if s.contains(&0) {
                return Err(BlockError::Malformed);
            }
            out[at..at + s.len()].copy_from_slice(s);
            out[at + s.len()] = 0;
            at += s.len() + 1;
        }
        Ok(len)
    }

    /// The block in `bytes`, all of them: the loader reads it from its own
    /// copy, never from the parent's object.
    pub fn read(bytes: &'a [u8]) -> Result<Block<'a>, BlockError> {
        let header = bytes.get(..HEADER).ok_or(BlockError::Malformed)?;
        if header[..8] != MAGIC {
            return Err(BlockError::Malformed);
        }
        let word = |i: usize| {
            let mut w = [0; 4];
            w.copy_from_slice(&header[8 + 4 * i..12 + 4 * i]);
            u32::from_le_bytes(w) as usize
        };
        let (version, len, umask, argc, envc) = (word(0), word(1), word(2), word(3), word(4));
        let (path_len, cwd_len, strings_len) = (word(5), word(6), word(7));
        let count = word(8);
        if version != BLOCK_VERSION as usize || count > DESCRIPTORS || word(9) != 0 {
            return Err(BlockError::Malformed);
        }
        if path_len > PATH_MAX || cwd_len > PATH_MAX {
            return Err(BlockError::NameTooLong);
        }
        let total = HEADER
            .checked_add(path_len)
            .and_then(|n| n.checked_add(cwd_len))
            .and_then(|n| n.checked_add(DESCRIPTOR * count))
            .and_then(|n| n.checked_add(strings_len));
        if total != Some(len) || len != bytes.len() {
            return Err(BlockError::Malformed);
        }
        if arg_size(argc, envc, strings_len) > ARG_MAX {
            return Err(BlockError::TooBig);
        }
        let path = &bytes[HEADER..HEADER + path_len];
        let cwd = &bytes[HEADER + path_len..HEADER + path_len + cwd_len];
        let at = HEADER + path_len + cwd_len;
        let descriptors = &bytes[at..at + DESCRIPTOR * count];
        let strings = &bytes[at + DESCRIPTOR * count..];
        let mut seen = [0u64; FD_MAX / 64];
        for chunk in descriptors.as_chunks::<DESCRIPTOR>().0 {
            let d = Descriptor::read(chunk).ok_or(BlockError::Malformed)?;
            let (word, bit) = (d.fd as usize / 64, 1u64 << (d.fd % 64));
            if seen[word] & bit != 0 {
                return Err(BlockError::Malformed);
            }
            seen[word] |= bit;
        }
        let nuls = strings.iter().filter(|&&b| b == 0).count();
        let well_formed = !path.is_empty()
            && !path.contains(&0)
            && !cwd.contains(&0)
            && (cwd.is_empty() || cwd[0] == b'/')
            && nuls == argc + envc
            && strings.last().is_none_or(|&b| b == 0);
        if !well_formed {
            return Err(BlockError::Malformed);
        }
        let long = |at: usize| u64::from_le_bytes(header[at..at + 8].try_into().unwrap());
        Ok(Block {
            umask: umask as u32,
            path,
            cwd,
            argc,
            envc,
            carried: Carried {
                pending: long(48),
                timers: long(56),
                alarm: long(64),
            },
            descriptors,
            strings,
        })
    }

    /// Writes `carried` into the block `out` that `write` or `write_with`
    /// made.
    pub fn carry(out: &mut [u8], carried: Carried) -> Result<(), BlockError> {
        let header = out.get_mut(..HEADER).ok_or(BlockError::Malformed)?;
        for (at, value) in [
            (48, carried.pending),
            (56, carried.timers),
            (64, carried.alarm),
        ] {
            header[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        Ok(())
    }

    /// The strings of `argv` and then of `envp`, each with its NUL.
    pub fn strings(&self) -> &'a [u8] {
        self.strings
    }

    /// The path the loader opens: the path when it is absolute, else the
    /// current directory and the path joined by one slash, into `out`;
    /// NameTooLong past PATH_MAX. `..` and links are the file service's to
    /// resolve.
    pub fn full_path<'o>(&self, out: &'o mut [u8; PATH_MAX]) -> Result<&'o [u8], BlockError> {
        let parts: [&[u8]; 3] = if self.path[0] == b'/' {
            [self.path, b"", b""]
        } else if self.cwd.is_empty() || self.cwd.last() == Some(&b'/') {
            [
                if self.cwd.is_empty() { b"/" } else { self.cwd },
                self.path,
                b"",
            ]
        } else {
            [self.cwd, b"/", self.path]
        };
        let len: usize = parts.iter().map(|p| p.len()).sum();
        if len > PATH_MAX {
            return Err(BlockError::NameTooLong);
        }
        let mut at = 0;
        for p in parts {
            out[at..at + p.len()].copy_from_slice(p);
            at += p.len();
        }
        Ok(&out[..len])
    }
}

/// The block of the parent's `len` bytes, which `source` gives byte by
/// byte: each is read once, into `copy`, and the block is read from the
/// copy alone, so a parent that writes its object meanwhile
/// changes nothing the loader checked. Malformed for a `copy` too short.
pub fn copy_block<'a>(
    source: impl Fn(usize) -> u8,
    len: usize,
    copy: &'a mut [u8],
) -> Result<Block<'a>, BlockError> {
    let copy = copy.get_mut(..len).ok_or(BlockError::Malformed)?;
    for (i, byte) in copy.iter_mut().enumerate() {
        *byte = source(i);
    }
    Block::read(copy)
}

/// The start area's header at START_AREA, which the program's start reads
/// (posix-crt): what the loader wrote for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Start {
    pub magic: [u8; 8],
    pub version: u32,
    /// SECURE: the program runs with a real ID other than the effective
    /// one, the secure mode of a set-ID program (AT_SECURE).
    pub flags: u32,
    pub umask: u32,
    pub argc: u32,
    /// The current directory, a C string; 0 for none.
    pub cwd: u64,
    /// The initial stack of a Linux process for the C library's start:
    /// argc, `argv`, NULL, `envp`, NULL, then AUXV_PAIRS pairs of zeros
    /// at `auxv` for the start to fill.
    pub stack: u64,
    pub auxv: u64,
    /// The values of the handles, by `Slot`; 0 for none.
    pub handles: [u64; SLOTS],
    /// The descriptors the program starts with (`Descriptor`, DESCRIPTOR
    /// bytes each) and their count.
    pub descriptors: u64,
    pub descriptor_count: u32,
    /// The entries of the memory map the loader hands over (`MapEntry`,
    /// MAP_ENTRY bytes each) and their count, at most MAP_ENTRIES.
    pub map_count: u32,
    /// What an exec carried (`Carried`), all 0 for a spawn.
    pub pending: u64,
    pub timers: u64,
    pub alarm: u64,
    pub map: u64,
    /// AT_RANDOM: 16 random bytes of the entropy service, which the loader
    /// took with one SEED of the program's verified Entropy session, when
    /// the flag RANDOM is set; zero otherwise.
    pub random: [u8; 16],
}

pub const START_MAGIC: [u8; 8] = *b"STAFSTRT";
pub const START_VERSION: u32 = 12;
pub const SECURE: u32 = 1;
/// The program is dynamic: the loader filled the auxiliary vector (`auxv`)
/// and the libc.so is in the space, so the start takes the vector as it is
/// and builds none.
pub const DYNAMIC: u32 = 2;
/// `Start.random` holds the 16 bytes of AT_RANDOM (`set_random`): the
/// auxiliary vector gives their address, `RANDOM_AT`.
pub const RANDOM: u32 = 4;
/// The caller may not read the program's file: the program leaves no core,
/// which would hold its read-only data.
pub const UNREADABLE: u32 = 8;
/// The program's soft RLIMIT_CORE is above 0: the start maps the room of the
/// dump.
pub const CORE_DUMPS: u32 = 16;
/// The pairs of the auxiliary vector the start may fill.
pub const AUXV_PAIRS: usize = 10;
/// The bytes of the header.
pub const START_SIZE: usize = core::mem::size_of::<Start>();
const _: () = assert!(START_SIZE == 240);
/// Where `Start.random` lies in the area, and its address in the program.
pub const RANDOM_OFFSET: usize = core::mem::offset_of!(Start, random);
pub const RANDOM_AT: u64 = START_AREA + RANDOM_OFFSET as u64;
/// Where the initial stack starts in the area: the header rounded up to 16,
/// the alignment the stack needs.
const STACK_AT: usize = START_SIZE.next_multiple_of(16);

/// The entries of the memory map the loader hands over at most: the three
/// segments of a program, the three of libc.so, its stack and the start area
/// itself.
pub const MAP_ENTRIES: usize = 8;
/// The bytes of an entry: the address u64, the pages u32, the access u32
/// (abi::Access) and the handle's value u64.
pub const MAP_ENTRY: usize = 24;

/// One mapped memory object the loader hands the program (spec 2, 3.2):
/// `pages` whole pages at `address` mapped with `access`, and the value of
/// a handle to the object that holds MAP_READ, DUPLICATE and TRANSFER
/// (and MAP_WRITE for a writable part) for the layer's map (posix-map). The
/// handle of the code has MAP_EXEC too, so a forked child maps the same
/// object; no handle of the code or read-only data has MAP_WRITE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapEntry {
    pub address: u64,
    pub pages: u32,
    pub access: abi::Access,
    pub handle: u64,
    /// The object is lazy (abi::MEM_LAZY): its pages take their frames at
    /// the first touch, and the layer's map treats it as it treats a
    /// thread's stack. Only a part mapped ReadWrite is lazy.
    pub lazy: bool,
}

/// The bit of the access word of an entry that marks a lazy object.
pub const MAP_LAZY: u32 = 1 << 8;

impl MapEntry {
    pub fn to_bytes(self) -> [u8; MAP_ENTRY] {
        let mut out = [0; MAP_ENTRY];
        out[..8].copy_from_slice(&self.address.to_le_bytes());
        out[8..12].copy_from_slice(&self.pages.to_le_bytes());
        let lazy = if self.lazy { MAP_LAZY } else { 0 };
        out[12..16].copy_from_slice(&(self.access.raw() as u32 | lazy).to_le_bytes());
        out[16..].copy_from_slice(&self.handle.to_le_bytes());
        out
    }

    /// The entry of `bytes`; None for no pages, an access that is none or a
    /// lazy object that is not ReadWrite.
    pub fn read(bytes: &[u8; MAP_ENTRY]) -> Option<MapEntry> {
        let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let long = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        let flags = word(12);
        let access = abi::Access::from_raw((flags & !MAP_LAZY).into())?;
        let lazy = flags & MAP_LAZY != 0;
        if lazy && access != abi::Access::ReadWrite {
            return None;
        }
        (word(8) > 0).then_some(MapEntry {
            address: long(0),
            pages: word(8),
            access,
            handle: long(16),
            lazy,
        })
    }
}

/// The bytes of the start area of `block`: the header, the initial stack,
/// room for MAP_ENTRIES entries of the map and the strings, rounded up to
/// 16.
pub const fn area_len(block: &Block<'_>) -> usize {
    let stack = 8 * (1 + block.argc + 1 + block.envc + 1 + 2 * AUXV_PAIRS);
    let strings = block.cwd.len() + 1 + block.strings.len() + block.descriptors.len();
    (STACK_AT + stack + MAP_ENTRIES * MAP_ENTRY + strings).next_multiple_of(16)
}

/// Writes the start area of `block` into `area`, which lies at `at` in the
/// program's space: the header with `flags` and `handles`, the initial
/// stack, the `maps` entries and the strings it points to. Malformed when
/// `area` is shorter than `area_len` or `maps` holds more than MAP_ENTRIES.
pub fn write_area(
    area: &mut [u8],
    at: u64,
    block: &Block<'_>,
    flags: u32,
    handles: [u64; SLOTS],
    maps: &[MapEntry],
) -> Result<(), BlockError> {
    if block.pending_terminals() != 0 {
        return Err(BlockError::Malformed);
    }
    let len = area_len(block);
    let area = area.get_mut(..len).ok_or(BlockError::Malformed)?;
    if maps.len() > MAP_ENTRIES {
        return Err(BlockError::Malformed);
    }
    let stack_at = STACK_AT;
    let words = 1 + block.argc + 1 + block.envc + 1 + 2 * AUXV_PAIRS;
    let maps_at = stack_at + 8 * words;
    for (i, entry) in maps.iter().enumerate() {
        area[maps_at + i * MAP_ENTRY..maps_at + (i + 1) * MAP_ENTRY]
            .copy_from_slice(&entry.to_bytes());
    }
    let strings_at = maps_at + MAP_ENTRIES * MAP_ENTRY;
    // The strings: the current directory, then those of the block.
    let cwd_at = strings_at;
    area[cwd_at..cwd_at + block.cwd.len()].copy_from_slice(block.cwd);
    area[cwd_at + block.cwd.len()] = 0;
    let copied_at = cwd_at + block.cwd.len() + 1;
    area[copied_at..copied_at + block.strings.len()].copy_from_slice(block.strings);
    let descriptors_at = copied_at + block.strings.len();
    area[descriptors_at..descriptors_at + block.descriptors.len()]
        .copy_from_slice(block.descriptors);
    let mut word = |i: usize, value: u64| {
        area[stack_at + 8 * i..stack_at + 8 * i + 8].copy_from_slice(&value.to_le_bytes());
    };
    word(0, block.argc as u64);
    // The pointers of argv, NULL, those of envp, NULL; the strings follow
    // one another, each ended by its NUL.
    let (mut index, mut start, mut n) = (1, copied_at, 0);
    for (i, _) in block.strings.iter().enumerate().filter(|(_, b)| **b == 0) {
        if n == block.argc {
            word(index, 0);
            index += 1;
        }
        word(index, at + start as u64);
        index += 1;
        start = copied_at + i + 1;
        n += 1;
    }
    if n == block.argc {
        word(index, 0);
        index += 1;
    }
    word(index, 0);
    index += 1;
    let auxv = index;
    for i in 0..2 * AUXV_PAIRS {
        word(auxv + i, 0);
    }
    let header = Start {
        magic: START_MAGIC,
        version: START_VERSION,
        flags,
        umask: block.umask,
        argc: block.argc as u32,
        cwd: if block.cwd.is_empty() {
            0
        } else {
            at + cwd_at as u64
        },
        stack: at + stack_at as u64,
        auxv: at + (stack_at + 8 * auxv) as u64,
        handles,
        descriptors: at + descriptors_at as u64,
        descriptor_count: (block.descriptors.len() / DESCRIPTOR) as u32,
        map_count: maps.len() as u32,
        pending: block.carried.pending,
        timers: block.carried.timers,
        alarm: block.carried.alarm,
        map: at + maps_at as u64,
        random: [0; 16],
    };
    // SAFETY: Start is repr(C) of integers and bytes with no padding
    // (START_SIZE is the sum of its fields), so its bytes are its value.
    let bytes: [u8; START_SIZE] = unsafe { core::mem::transmute(header) };
    area[..START_SIZE].copy_from_slice(&bytes);
    Ok(())
}

/// Puts `random`, the bytes of AT_RANDOM, in the header of the start area
/// `area` that `write_area` wrote, and sets the flag RANDOM. False when
/// the area is shorter than the header.
pub fn set_random(area: &mut [u8], random: &[u8; 16]) -> bool {
    let Some(header) = area.get_mut(..START_SIZE) else {
        return false;
    };
    header[RANDOM_OFFSET..RANDOM_OFFSET + 16].copy_from_slice(random);
    let flags = u32::from_le_bytes([header[12], header[13], header[14], header[15]]) | RANDOM;
    header[12..16].copy_from_slice(&flags.to_le_bytes());
    true
}

impl Start {
    /// The header at the start of `area`, when it has the signature and
    /// the version.
    pub fn read(area: &[u8]) -> Option<Start> {
        let bytes: [u8; START_SIZE] = area.get(..START_SIZE)?.try_into().ok()?;
        // SAFETY: any bytes are a value of Start, which holds integers and
        // bytes alone.
        let start: Start = unsafe { core::mem::transmute(bytes) };
        (start.magic == START_MAGIC && start.version == START_VERSION).then_some(start)
    }
}

/// The auxiliary vector of a dynamic program, which the loader fills
/// (spec 2, 3.12.3): the C library's start reads these keys at `Start.auxv`.
pub mod auxv {
    pub const AT_NULL: u64 = 0;
    pub const AT_PHDR: u64 = 3;
    pub const AT_PHENT: u64 = 4;
    pub const AT_PHNUM: u64 = 5;
    pub const AT_PAGESZ: u64 = 6;
    pub const AT_BASE: u64 = 7;
    pub const AT_SECURE: u64 = 23;
    /// The address of 16 random bytes (Linux's AT_RANDOM): `Start.random`.
    pub const AT_RANDOM: u64 = 25;
    pub const AT_MINSIGSTKSZ: u64 = 51;
    pub const SIGNAL_STACK_BYTES: u64 = 16_384;
    /// The address of the `PT_TLS` header of libc.so in its space (the one
    /// static TLS module); the number is the C library's too.
    pub const AT_STAFETO_TLS: u64 = 0x7374_0001;
}

/// The pairs of the auxiliary vector of a dynamic program, in the order
/// PHDR, PHENT, PHNUM, PAGESZ, SECURE, BASE, STAFETO_TLS, MINSIGSTKSZ, RANDOM, NULL: the
/// program headers in memory (`phdr`), the bytes of one (`phent`), their
/// count, the secure mode (0 or 1), libc.so's base address, the address of
/// its TLS header and, with `random`, that of the 16 bytes of AT_RANDOM
/// (`RANDOM_AT`; without them the pair is AT_NULL).
/// AT_ENTRY is not passed: the start jumps to the program itself.
pub const fn dynamic_auxv(
    phdr: u64,
    phent: u64,
    phnum: u64,
    secure: bool,
    tls_header: u64,
    random: bool,
) -> [(u64, u64); AUXV_PAIRS] {
    [
        (auxv::AT_PHDR, phdr),
        (auxv::AT_PHENT, phent),
        (auxv::AT_PHNUM, phnum),
        (auxv::AT_PAGESZ, PAGE),
        (auxv::AT_SECURE, secure as u64),
        (auxv::AT_BASE, LIBRARY_BASE),
        (auxv::AT_STAFETO_TLS, tls_header),
        (auxv::AT_MINSIGSTKSZ, auxv::SIGNAL_STACK_BYTES),
        if random {
            (auxv::AT_RANDOM, RANDOM_AT)
        } else {
            (auxv::AT_NULL, 0)
        },
        (auxv::AT_NULL, 0),
    ]
}

/// The regions a copy takes at most: the kernel's mappings of a process
/// (abi::MAX_MAPPINGS), which the layer's map holds at most (posix-map).
pub const REGIONS_MAX: usize = abi::MAX_MAPPINGS as usize;
/// The bytes of an entry of Regions: the address u64, the pages u32, the
/// access u32 (abi::Access), the first page of the object the region shows
/// u32 and the flags u32 (`REGION_SHARED`, `REGION_IMAGE`).
pub const REGION: usize = 24;
/// The heap of the POSIX layer, where the chunks of its map lie.
pub const HEAP_ROOM: Range<u64> = 0x1000_0000..0x5000_0000;
/// The rooms of a program's layout a region of a copy lies in, each whole
/// in one: the segments, libc.so, the layer's heap, the start area and the main
/// stack. The loader's region, the page of the record, the clock's page
/// and the buffers of the threads lie in none.
pub const ROOMS: [Range<u64>; 5] = [
    PROGRAM_ROOM,
    LIBRARY_ROOM,
    HEAP_ROOM,
    START_AREA..START_AREA + AREA_MAX,
    abi::INIT_STACK_TOP - STACK_MAX..abi::INIT_STACK_TOP,
];

/// One region of the parent's memory a copy takes: `pages` whole pages
/// from `address`, mapped with `access`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    pub address: u64,
    pub pages: u32,
    pub access: abi::Access,
    /// The first page of the handle's object the region shows.
    pub offset: u32,
    /// The region is shared (MAP_SHARED): the child maps the object itself
    /// and copies nothing.
    pub shared: bool,
    /// The region is the program's image (code or read-only data): the
    /// child maps the same object and copies nothing. Only with the access
    /// Read or ReadExec and not shared.
    pub image: bool,
    /// The region is a lazy object (abi::MEM_LAZY, a thread's stack): the
    /// handle is a read-only duplicate, and the child makes a lazy object of
    /// its own at the same address and copies the pages that have frames.
    pub lazy: bool,
}

/// Flag of an entry of Regions: the object is shared with the child.
pub const REGION_SHARED: u32 = 1;
/// Flag of an entry of Regions: the object is the program's image, shared
/// with the child without a copy.
pub const REGION_IMAGE: u32 = 2;
/// Flag of an entry of Regions: the object is lazy, and the child makes a
/// lazy object of its own and copies the pages that have frames.
pub const REGION_LAZY: u32 = 4;

impl Region {
    /// The first address past the region.
    pub const fn end(&self) -> u64 {
        self.address.saturating_add(self.pages as u64 * PAGE)
    }

    pub fn write(&self, w: &mut proto_wire::Writer) -> Result<(), Status> {
        w.u64(self.address)?;
        w.u32(self.pages)?;
        w.u32(self.access.raw() as u32)?;
        w.u32(self.offset)?;
        w.u32(
            if self.shared { REGION_SHARED } else { 0 }
                | if self.image { REGION_IMAGE } else { 0 }
                | if self.lazy { REGION_LAZY } else { 0 },
        )
    }

    /// BAD_SIZE out of the layout, for no pages, an unknown flag, or an
    /// image that is shared or writable.
    pub fn read(r: &mut Reader<'_>) -> Result<Region, Status> {
        let (address, pages, access) = (r.u64()?, r.u32()?, r.u32()?);
        let (offset, flags) = (r.u32()?, r.u32()?);
        let access = abi::Access::from_raw(access.into()).ok_or(Status::BadSize)?;
        if pages == 0 || flags & !(REGION_SHARED | REGION_IMAGE | REGION_LAZY) != 0 {
            return Err(Status::BadSize);
        }
        // A lazy object stays with its payer: neither shared nor the image.
        if flags & REGION_LAZY != 0 && flags & (REGION_SHARED | REGION_IMAGE) != 0 {
            return Err(Status::BadSize);
        }
        let image = flags & REGION_IMAGE != 0;
        if image
            && (flags & REGION_SHARED != 0
                || !matches!(access, abi::Access::Read | abi::Access::ReadExec))
        {
            return Err(Status::BadSize);
        }
        Ok(Region {
            address,
            pages,
            access,
            offset,
            shared: flags & REGION_SHARED != 0,
            image,
            lazy: flags & REGION_LAZY != 0,
        })
    }

    /// Whether `address` lies in the region.
    pub const fn holds(&self, address: u64) -> bool {
        self.address <= address && address < self.end()
    }
}

const PAGE: u64 = 4096;

/// The room of ROOMS that holds all of `region`, which starts on a page;
/// None for none.
pub fn room_of(region: &Region) -> Option<usize> {
    if !region.address.is_multiple_of(PAGE) {
        return None;
    }
    let end = region.address.checked_add(region.pages as u64 * PAGE)?;
    ROOMS
        .iter()
        .position(|room| room.start <= region.address && end <= room.end)
}

/// Whether a copy that holds `held` takes `region` too: inside a room
/// (`room_of`), apart from every region it holds, and fewer than
/// REGIONS_MAX before it; BAD_SIZE otherwise.
pub fn admit(held: &[Region], region: &Region) -> Result<(), Status> {
    if held.len() >= REGIONS_MAX || room_of(region).is_none() {
        return Err(Status::BadSize);
    }
    if held
        .iter()
        .any(|h| h.address < region.end() && region.address < h.end())
    {
        return Err(Status::BadSize);
    }
    Ok(())
}

/// Whether a handle of Regions names what a region may be copied from: a
/// memory object with MAP_READ. A window on a device's registers, any
/// other kind and a memory object the loader may not read are refused.
/// (A buffer of a device made with MEM_CONTIGUOUS is a memory object the
/// kernel shows as any other; a POSIX process has none: it holds no device
/// resource.)
pub fn region_object(kind: abi::ObjectKind, rights: abi::Rights) -> bool {
    kind == abi::ObjectKind::Memory && rights.contains(abi::Rights::MAP_READ)
}

/// The body of Fork: where the copy goes on, the address `pc` of the
/// layer's code it jumps to with the stack pointer `sp` and x0 = 0, the
/// address `transfer` of TRANSFER_SIZE bytes of the layer's data the
/// loader writes the child's handles into (`write_transfer`), and how many
/// regions Regions brings. `required_mask` names the sessions the copied
/// layer needs, using Slot bits; HandlesDone checks all of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fork {
    pub pc: u64,
    pub sp: u64,
    pub transfer: u64,
    pub regions: u32,
    pub required_mask: u32,
}

impl Fork {
    pub fn write(&self, w: &mut proto_wire::Writer) -> Result<(), Status> {
        w.u64(self.pc)?;
        w.u64(self.sp)?;
        w.u64(self.transfer)?;
        w.u32(self.regions)?;
        w.u32(self.required_mask)
    }

    /// BAD_SIZE out of the layout, for no regions, past REGIONS_MAX or
    /// a required slot outside Slot::GIVEN.
    pub fn read(mut r: Reader<'_>) -> Result<Fork, Status> {
        let (pc, sp, transfer, regions, required_mask) =
            (r.u64()?, r.u64()?, r.u64()?, r.u32()?, r.u32()?);
        r.finish()?;
        if regions == 0 || regions as usize > REGIONS_MAX || required_mask & !Slot::GIVEN_MASK != 0
        {
            return Err(Status::BadSize);
        }
        Ok(Fork {
            pc,
            sp,
            transfer,
            regions,
            required_mask,
        })
    }
}

/// Whether the copy of `fork` may go with the regions `held`, all of
/// them come: `pc` in code (ReadExec) on an instruction, `sp` in or at the
/// top of a writable region and 16-byte aligned, and the transfer whole in
/// one writable region and 8-byte aligned; BAD_SIZE otherwise.
pub fn check_fork(fork: &Fork, held: &[Region]) -> Result<(), Status> {
    use abi::Access::{ReadExec, ReadWrite};
    let fits = held.len() == fork.regions as usize
        && fork.pc.is_multiple_of(4)
        && held
            .iter()
            .any(|r| r.access == ReadExec && r.holds(fork.pc))
        && fork.sp.is_multiple_of(16)
        && held
            .iter()
            .any(|r| r.access == ReadWrite && r.address < fork.sp && fork.sp <= r.end())
        && fork.transfer.is_multiple_of(8)
        && fork
            .transfer
            .checked_add(TRANSFER_SIZE as u64)
            .is_some_and(|end| {
                held.iter()
                    .any(|r| r.access == ReadWrite && r.address <= fork.transfer && end <= r.end())
            });
    if fits { Ok(()) } else { Err(Status::BadSize) }
}

/// Whether a private region joins a group: writable, or without access
/// (copied writable, protected once filled).
pub fn groupable(region: &Region) -> bool {
    !region.shared
        && !region.image
        && !region.lazy
        && matches!(region.access, abi::Access::ReadWrite | abi::Access::None)
}

/// The objects of a copy of `sorted`, regions sorted by address: the
/// range of the regions each takes, adjacent private writable regions
/// (and those without access) one object (the chunks of the layer's heap),
/// any other region one of its own.
pub fn groups(sorted: &[Region]) -> impl Iterator<Item = Range<usize>> + '_ {
    let mut at = 0;
    core::iter::from_fn(move || {
        let first = sorted.get(at)?;
        let start = at;
        at += 1;
        if groupable(first) {
            while let Some(next) = sorted.get(at) {
                if !groupable(next) || next.address != sorted[at - 1].end() {
                    break;
                }
                at += 1;
            }
        }
        Some(start..at)
    })
}

/// The signature of a transfer.
pub const TRANSFER_MAGIC: [u8; 8] = *b"STAFFORK";
/// The bytes of a transfer: the signature, the child's handles by `Slot`
/// (u64 each, 0 for none), the count u32 of the entries of its memory
/// map and 4 zero bytes, then REGIONS_MAX entries (`ForkEntry`).
pub const TRANSFER_SIZE: usize = 8 + 8 * SLOTS + 8 + REGIONS_MAX * FORK_ENTRY;

/// The bytes of an entry of a transfer: the address u64, the pages u32, the
/// access u32 (abi::Access), the handle's value u64, the first page of
/// the object the entry shows u32 and the flags u32 (`ENTRY_CONTINUES`,
/// `ENTRY_SHARED`, `ENTRY_IMAGE`).
pub const FORK_ENTRY: usize = 32;
/// Flag of a `ForkEntry`: the entry shows the object of the entry before it
/// (the handle is 0 and the offset counts in that object).
pub const ENTRY_CONTINUES: u32 = 1;
/// Flag of a `ForkEntry`: the object is shared with other processes.
pub const ENTRY_SHARED: u32 = 2;
/// Flag of a `ForkEntry`: the object is the program's image (code or
/// read-only data), the same object the parent maps.
pub const ENTRY_IMAGE: u32 = 4;
/// Flag of a `ForkEntry`: the object is a lazy one the child made (a stack).
pub const ENTRY_LAZY: u32 = 8;

/// One entry (one kernel mapping) of a copy's memory map.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForkEntry {
    pub address: u64,
    pub pages: u32,
    pub access: abi::Access,
    pub handle: u64,
    pub offset: u32,
    pub continues: bool,
    pub shared: bool,
    pub image: bool,
    pub lazy: bool,
}

impl ForkEntry {
    pub fn to_bytes(self) -> [u8; FORK_ENTRY] {
        let mut out = [0; FORK_ENTRY];
        out[..8].copy_from_slice(&self.address.to_le_bytes());
        out[8..12].copy_from_slice(&self.pages.to_le_bytes());
        out[12..16].copy_from_slice(&(self.access.raw() as u32).to_le_bytes());
        out[16..24].copy_from_slice(&self.handle.to_le_bytes());
        out[24..28].copy_from_slice(&self.offset.to_le_bytes());
        let flags = (u32::from(self.continues) * ENTRY_CONTINUES)
            | (u32::from(self.shared) * ENTRY_SHARED)
            | (u32::from(self.image) * ENTRY_IMAGE)
            | (u32::from(self.lazy) * ENTRY_LAZY);
        out[28..].copy_from_slice(&flags.to_le_bytes());
        out
    }

    /// The entry of `bytes`; None for no pages, an unknown access or flag.
    pub fn read(bytes: &[u8; FORK_ENTRY]) -> Option<ForkEntry> {
        let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let long = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        let access = abi::Access::from_raw(word(12).into())?;
        let flags = word(28);
        let known = ENTRY_CONTINUES | ENTRY_SHARED | ENTRY_IMAGE | ENTRY_LAZY;
        // As Region::read: an image is read-only and not shared.
        let image = flags & ENTRY_IMAGE != 0;
        let allowed = !image
            || (flags & ENTRY_SHARED == 0
                && matches!(access, abi::Access::Read | abi::Access::ReadExec));
        (word(8) > 0 && flags & !known == 0 && allowed).then_some(ForkEntry {
            address: long(0),
            pages: word(8),
            access,
            handle: long(16),
            offset: word(24),
            continues: flags & ENTRY_CONTINUES != 0,
            shared: flags & ENTRY_SHARED != 0,
            image: flags & ENTRY_IMAGE != 0,
            lazy: flags & ENTRY_LAZY != 0,
        })
    }
}

/// Writes the transfer of a copy into `out`: the child's `handles` by
/// `Slot` and the objects of its memory map, `map`, REGIONS_MAX at most;
/// Malformed otherwise or for `out` short of TRANSFER_SIZE.
pub fn write_transfer(
    out: &mut [u8],
    handles: [u64; SLOTS],
    map: &[ForkEntry],
) -> Result<(), BlockError> {
    let out = out.get_mut(..TRANSFER_SIZE).ok_or(BlockError::Malformed)?;
    if map.len() > REGIONS_MAX {
        return Err(BlockError::Malformed);
    }
    out.fill(0);
    out[..8].copy_from_slice(&TRANSFER_MAGIC);
    for (i, h) in handles.iter().enumerate() {
        out[8 + 8 * i..16 + 8 * i].copy_from_slice(&h.to_le_bytes());
    }
    let count = 8 + 8 * SLOTS;
    out[count..count + 4].copy_from_slice(&(map.len() as u32).to_le_bytes());
    for (i, entry) in map.iter().enumerate() {
        let at = count + 8 + i * FORK_ENTRY;
        out[at..at + FORK_ENTRY].copy_from_slice(&entry.to_bytes());
    }
    Ok(())
}

/// The transfer a copy's loader wrote: the child's handles by `Slot` and
/// the objects of its memory map.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transfer<'a> {
    pub handles: [u64; SLOTS],
    map: &'a [u8],
}

impl<'a> Transfer<'a> {
    /// The transfer in `bytes`, with its signature and a count up to
    /// REGIONS_MAX; None otherwise.
    pub fn read(bytes: &'a [u8]) -> Option<Transfer<'a>> {
        let bytes = bytes.get(..TRANSFER_SIZE)?;
        if bytes[..8] != TRANSFER_MAGIC {
            return None;
        }
        let mut handles = [0; SLOTS];
        for (i, h) in handles.iter_mut().enumerate() {
            *h = u64::from_le_bytes(bytes[8 + 8 * i..16 + 8 * i].try_into().ok()?);
        }
        let at = 8 + 8 * SLOTS;
        let count = u32::from_le_bytes(bytes[at..at + 4].try_into().ok()?) as usize;
        if count > REGIONS_MAX {
            return None;
        }
        Some(Transfer {
            handles,
            map: &bytes[at + 8..at + 8 + count * FORK_ENTRY],
        })
    }

    /// The entries of the child's memory map; a malformed one is left out.
    pub fn map(&self) -> impl Iterator<Item = ForkEntry> + 'a {
        self.map
            .as_chunks::<FORK_ENTRY>()
            .0
            .iter()
            .filter_map(ForkEntry::read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto_wire::Writer;

    fn block(out: &mut [u8], argv: &[&[u8]], envp: &[&[u8]]) -> usize {
        Block::write(
            out,
            b"ls",
            b"/etc",
            0o022,
            argv.iter().copied(),
            envp.iter().copied(),
        )
        .unwrap()
    }

    #[test]
    fn a_block_round_trips() {
        let mut out = vec![0; BLOCK_MAX];
        let len = block(&mut out, &[b"ls", b"-l"], &[b"X=1"]);
        let read = Block::read(&out[..len]).unwrap();
        assert_eq!(
            (read.path, read.cwd, read.umask),
            (&b"ls"[..], &b"/etc"[..], 0o022)
        );
        assert_eq!((read.argc, read.envc), (2, 1));
        assert_eq!(read.strings(), b"ls\0-l\0X=1\0");
        let mut path = [0; PATH_MAX];
        assert_eq!(read.full_path(&mut path), Ok(&b"/etc/ls"[..]));
    }

    /// The loader checks its own copy: each field out of the layout is
    /// refused, and a length past the bytes it copied too.
    #[test]
    fn a_block_out_of_the_layout_is_refused() {
        let mut out = vec![0; BLOCK_MAX];
        let len = block(&mut out, &[b"ls"], &[]);
        let good = out[..len].to_vec();
        assert_eq!(Block::read(&good[..len - 1]), Err(BlockError::Malformed));
        for (at, value) in [
            (0, b'x'),
            (8, (BLOCK_VERSION + 1) as u8),
            (12, 0xFF),
            (20, 2),
            (24, 1),
            (28, 0),
            (40, 1),
        ] {
            let mut bad = good.clone();
            bad[at] = value;
            assert!(Block::read(&bad).is_err(), "byte {at}");
        }
        // A length that runs past the copy.
        let mut bad = good.clone();
        bad[12..16].copy_from_slice(&(len as u32 + 4096).to_le_bytes());
        assert_eq!(Block::read(&bad), Err(BlockError::Malformed));
        // A header whose fields agree, past the bytes that were copied.
        assert_eq!(Block::read(&good[..HEADER]), Err(BlockError::Malformed));
        // A string without its NUL.
        let mut bad = good.clone();
        *bad.last_mut().unwrap() = b'x';
        assert_eq!(Block::read(&bad), Err(BlockError::Malformed));
        // A relative current directory.
        let mut bad = good;
        bad[HEADER + 2] = b'e';
        assert_eq!(Block::read(&bad), Err(BlockError::Malformed));
    }

    /// {ARG_MAX}: 128 KiB of strings and pointers pass, one byte more is
    /// E2BIG, at the writer and at the reader.
    #[test]
    fn arg_max_is_128_kib() {
        let mut out = vec![0; BLOCK_MAX + 4096];
        let room = ARG_MAX - 8 * 3 - 1;
        let long = vec![b'a'; room];
        assert!(
            Block::write(
                &mut out,
                b"/a",
                b"",
                0,
                [&long[..]].into_iter(),
                [].into_iter()
            )
            .is_ok()
        );
        let longer = vec![b'a'; room + 1];
        assert_eq!(
            Block::write(
                &mut out,
                b"/a",
                b"",
                0,
                [&longer[..]].into_iter(),
                [].into_iter()
            ),
            Err(BlockError::TooBig)
        );
        let len = block(&mut out, &[b"ls"], &[]);
        let mut bad = out[..len].to_vec();
        bad[20..24].copy_from_slice(&(ARG_MAX as u32 / 8).to_le_bytes());
        assert_eq!(Block::read(&bad), Err(BlockError::TooBig));
        let deep = vec![b'd'; PATH_MAX + 1];
        assert_eq!(
            Block::write(&mut out, &deep, b"", 0, [].into_iter(), [].into_iter()),
            Err(BlockError::NameTooLong)
        );
    }

    /// The start area of the largest block {ARG_MAX} lets through, with the longest current
    /// directory and every descriptor, lies inside AREA_MAX: 33 pages of 64.
    #[test]
    fn the_area_of_the_largest_block_fits_area_max() {
        let mut out = vec![0; BLOCK_MAX + 4096];
        // Three strings (7 bytes with their NULs besides `room`) and five pointers, two of them NULL.
        let room = ARG_MAX - 7 - 8 * 5;
        let long = vec![b'a'; room];
        let mut cwd = vec![b'c'; PATH_MAX];
        cwd[0] = b'/';
        let len = Block::write(
            &mut out,
            b"/a",
            &cwd,
            0,
            [&long[..], b"x"].into_iter(),
            [&b"E=1"[..]].into_iter(),
        )
        .unwrap();
        let read = Block::read(&out[..len]).unwrap();
        let area = area_len(&read);
        assert!(area > ARG_MAX, "{area}");
        assert!(area as u64 <= AREA_MAX, "{area} of {AREA_MAX}");
        assert_eq!(area_len(&read).next_multiple_of(4096), 33 * 4096);
    }

    #[test]
    fn the_full_path_joins_the_current_directory() {
        let mut out = vec![0; BLOCK_MAX];
        let mut path = [0; PATH_MAX];
        for (p, cwd, full) in [
            (&b"/bin/ls"[..], &b"/etc"[..], &b"/bin/ls"[..]),
            (b"ls", b"/", b"/ls"),
            (b"ls", b"", b"/ls"),
            (b"./ls", b"/bin", b"/bin/./ls"),
        ] {
            let len = Block::write(&mut out, p, cwd, 0, [].into_iter(), [].into_iter()).unwrap();
            let read = Block::read(&out[..len]).unwrap();
            assert_eq!(read.full_path(&mut path), Ok(full));
        }
        let cwd = vec![b'c'; PATH_MAX];
        let mut cwd = cwd;
        cwd[0] = b'/';
        let len = Block::write(&mut out, b"x", &cwd, 0, [].into_iter(), [].into_iter()).unwrap();
        let read = Block::read(&out[..len]).unwrap();
        assert_eq!(read.full_path(&mut path), Err(BlockError::NameTooLong));
    }

    /// Handles takes Files, Clock, Driver, Pipes and Terminal, each once,
    /// four handles at most: a fifth, a slot twice, another slot are
    /// refused.
    #[test]
    fn handles_name_given_slots_once() {
        let body = |slots: &[u32]| {
            let mut w = Writer::new();
            for s in slots {
                w.u32(*s).unwrap();
            }
            w
        };
        let w = body(&[4, 5, 6]);
        assert_eq!(
            handle_slots(Reader::new(w.as_bytes()), 3),
            Ok([
                Some(Slot::Files),
                Some(Slot::Clock),
                Some(Slot::Driver),
                None
            ])
        );
        let w = body(&[8, 4, 5, 6]);
        assert_eq!(
            handle_slots(Reader::new(w.as_bytes()), 4),
            Ok([
                Some(Slot::Pipes),
                Some(Slot::Files),
                Some(Slot::Clock),
                Some(Slot::Driver)
            ])
        );
        let w = body(&[9]);
        assert_eq!(
            handle_slots(Reader::new(w.as_bytes()), 1),
            Ok([Some(Slot::Terminal), None, None, None])
        );
        let w = body(&[10]);
        assert_eq!(
            handle_slots(Reader::new(w.as_bytes()), 1),
            Ok([Some(Slot::Entropy), None, None, None])
        );
        let w = body(&[11]);
        assert_eq!(
            handle_slots(Reader::new(w.as_bytes()), 1),
            Ok([Some(Slot::Display), None, None, None])
        );
        let w = body(&[12]);
        assert_eq!(
            handle_slots(Reader::new(w.as_bytes()), 1),
            Ok([Some(Slot::Net), None, None, None])
        );
        let w = body(&[13]);
        assert_eq!(
            handle_slots(Reader::new(w.as_bytes()), 1),
            Ok([Some(Slot::Packages), None, None, None])
        );
        for (slots, count) in [
            (&[16][..], 1),
            (&[15, 15][..], 2),
            (&[14, 14][..], 2),
            (&[13, 13][..], 2),
            (&[12, 12][..], 2),
            (&[11, 11][..], 2),
            (&[10, 10][..], 2),
            (&[4, 5, 6, 8, 5][..], 5),
            (&[8, 8][..], 2),
            (&[4, 4][..], 2),
            (&[2][..], 1),
            (&[7][..], 1),
            (&[4, 5][..], 1),
        ] {
            let w = body(slots);
            assert_eq!(
                handle_slots(Reader::new(w.as_bytes()), count),
                Err(Status::BadSize),
                "{slots:?}"
            );
        }
    }

    /// The block is read from the loader's copy: a parent that changes its
    /// bytes after they were copied changes nothing, and each byte of its
    /// object is read once.
    #[test]
    fn the_block_is_checked_in_the_copy() {
        use core::cell::Cell;
        let mut good = vec![0; BLOCK_MAX];
        let len = block(&mut good, &[b"ls"], &[]);
        let reads = Cell::new(0usize);
        // The parent's object: good bytes at the first read of each, a
        // forged argc ever after (a parent that writes meanwhile).
        let seen = vec![Cell::new(false); len];
        let source = |i: usize| {
            reads.set(reads.get() + 1);
            if seen[i].replace(true) {
                if i == 20 { 9 } else { good[i] }
            } else {
                good[i]
            }
        };
        let mut copy = vec![0; len];
        let read = copy_block(source, len, &mut copy).unwrap();
        assert_eq!(read.argc, 1);
        assert_eq!(reads.get(), len, "each byte once");
        assert!(copy_block(|i| good[i], len, &mut [0; 8]).is_err());
    }

    /// The main stack is 1 MiB unless the file asks for a size, in whole
    /// pages, and 8 MiB at most.
    #[test]
    fn the_main_stack_follows_the_file_within_limits() {
        assert_eq!(stack_size(0), 1 << 20, "none asked");
        assert_eq!(stack_size(8192), STACK_MIN);
        assert_eq!(
            stack_size(256 << 10),
            256 << 10,
            "an explicit size wins, smaller too"
        );
        assert_eq!(stack_size(1 << 20), 1 << 20);
        assert_eq!(stack_size((1 << 20) + 1), (1 << 20) + 4096);
        assert_eq!(stack_size(1 << 40), STACK_MAX);
        assert_eq!(stack_hot(STACK_SIZE), 64 << 10);
        assert_eq!(stack_hot(STACK_MIN), STACK_MIN);
        assert_eq!(stack_hot(2 * 4096), 2 * 4096);
    }

    /// The room of a program's segments leaves out the loader's region, the
    /// layer's fixed pages, the start area and the stack.
    #[test]
    fn the_program_room_keeps_off_the_reserved_pages() {
        let fixed = [
            0x200_0000,  // the buffers of the layer's threads
            0x0D00_0000, // the page of the record (proto_process::PAGE_ADDRESS)
            0x0E00_0000, // the clock's page
            0x1000_0000, // the heap
            START_AREA,
            abi::INIT_STACK_TOP - STACK_SIZE,
            abi::INIT_STACK_TOP - STACK_MAX,
            LOADER_BASE,
        ];
        for address in fixed {
            assert!(!PROGRAM_ROOM.contains(&address), "{address:#x}");
        }
        assert!(
            PROGRAM_ROOM.contains(&0x20_0000),
            "where lld puts a program"
        );
        const { assert!(START_AREA + AREA_MAX <= abi::INIT_STACK_TOP - STACK_MAX - 4096) };
    }

    /// The start area: the header names the stack, whose pointers name
    /// the strings in the area, `argv` then `envp`, each list ended by
    /// NULL, then the zero pairs of the auxiliary vector.
    #[test]
    fn the_start_area_points_into_itself() {
        let mut out = vec![0; BLOCK_MAX];
        for (argv, envp) in [
            (&[&b"ls"[..], b"/etc"][..], &[&b"X=1"[..]][..]),
            (&[&b"ls"[..]][..], &[][..]),
            (&[][..], &[&b"A=b"[..], b"C="][..]),
        ] {
            let len = block(&mut out, argv, envp);
            let read = Block::read(&out[..len]).unwrap();
            let at = START_AREA;
            let mut area = vec![0xAA; area_len(&read)];
            let handles = [1, 2, 3, 4, 5, 6, 0, 8, 9, 10, 11, 12, 13, 14, 15, 16];
            write_area(&mut area, at, &read, SECURE, handles, &[]).unwrap();
            assert!(write_area(&mut vec![0; area.len() - 1], at, &read, 0, handles, &[]).is_err());
            let start = Start::read(&area).unwrap();
            assert_eq!(
                (start.flags, start.umask, start.handles),
                (SECURE, 0o022, handles)
            );
            let word = |addr: u64| {
                let i = (addr - at) as usize;
                u64::from_le_bytes(area[i..i + 8].try_into().unwrap())
            };
            let string = |addr: u64| {
                let i = (addr - at) as usize;
                let end = area[i..].iter().position(|&b| b == 0).unwrap();
                area[i..i + end].to_vec()
            };
            assert_eq!(string(start.cwd), b"/etc");
            assert_eq!(word(start.stack), argv.len() as u64);
            let mut p = start.stack + 8;
            for a in argv {
                assert_eq!(string(word(p)), *a);
                p += 8;
            }
            assert_eq!(word(p), 0);
            p += 8;
            for e in envp {
                assert_eq!(string(word(p)), *e);
                p += 8;
            }
            assert_eq!(word(p), 0);
            assert_eq!(start.auxv, p + 8);
            for i in 0..2 * AUXV_PAIRS as u64 {
                assert_eq!(word(start.auxv + 8 * i), 0);
            }
            assert_eq!(start.stack % 16, 0);
        }
    }

    /// A timerfd rides in the block and back with its clock, flags, deadline and period, needs no
    /// slot, and a forged word, a disarmed timer with a deadline or an unknown clock is refused.
    #[test]
    fn a_timerfd_descriptor_goes_there_and_back_and_needs_no_slot() {
        for (word, deadline, period) in [
            (
                TIMERFD_MONOTONIC | TIMERFD_ARMED,
                123_456_789_012,
                5_000_000,
            ),
            (
                TIMERFD_REALTIME | TIMERFD_NONBLOCK | TIMERFD_ARMED,
                u64::MAX,
                0,
            ),
            (TIMERFD_MONOTONIC | TIMERFD_NONBLOCK, 0, 0),
        ] {
            let d = Descriptor {
                fd: 7,
                names: Names::Timerfd {
                    word,
                    deadline,
                    period,
                },
            };
            assert_eq!(Descriptor::read(&d.bytes()), Some(d));
        }
        let make = |word, deadline, period| {
            Descriptor {
                fd: 7,
                names: Names::Timerfd {
                    word,
                    deadline,
                    period,
                },
            }
            .bytes()
        };
        // A clock the layer has no timer on, a flag nobody defined, a deadline on a disarmed timer.
        assert_eq!(Descriptor::read(&make(2 | TIMERFD_ARMED, 1, 0)), None);
        assert_eq!(Descriptor::read(&make(1 | 1 << 10, 0, 0)), None);
        assert_eq!(Descriptor::read(&make(1, 5, 0)), None);
        assert_eq!(Descriptor::read(&make(1, 0, 5)), None);
        assert_eq!(
            u32::from_le_bytes(make(1, 0, 0)[4..8].try_into().unwrap()),
            13
        );
        let list = [Descriptor {
            fd: 7,
            names: Names::Timerfd {
                word: TIMERFD_MONOTONIC | TIMERFD_ARMED,
                deadline: 9,
                period: 3,
            },
        }];
        let mut out = vec![0; BLOCK_MAX];
        let len = Block::write_with(
            &mut out,
            b"/bin/x",
            b"/",
            0,
            [&b"x"[..]].into_iter(),
            [].into_iter(),
            &list,
        )
        .unwrap();
        let read = Block::read(&out[..len]).unwrap();
        assert_eq!(read.descriptors().next(), Some(list[0]));
        for slot in [
            Slot::Files,
            Slot::Data,
            Slot::Pipes,
            Slot::Terminal,
            Slot::Net,
            Slot::Layer,
        ] {
            assert!(!read.needs(slot), "{slot:?}");
        }
    }

    /// A signalfd rides in the block and back with its flag and mask, needs no slot, and a forged
    /// word, a mask with SIGKILL or SIGSTOP or a word in the third field is refused.
    #[test]
    fn a_signalfd_descriptor_goes_there_and_back_and_needs_no_slot() {
        for (word, mask) in [
            (0, 0),
            (SIGNALFD_NONBLOCK, 1 << 14),
            (0, !(1u64 << 8 | 1 << 18)),
        ] {
            let d = Descriptor {
                fd: 5,
                names: Names::Signalfd { word, mask },
            };
            assert_eq!(Descriptor::read(&d.bytes()), Some(d));
        }
        let make = |word, mask| {
            Descriptor {
                fd: 5,
                names: Names::Signalfd { word, mask },
            }
            .bytes()
        };
        assert_eq!(Descriptor::read(&make(2, 1)), None);
        assert_eq!(Descriptor::read(&make(0, 1 << 8)), None);
        assert_eq!(Descriptor::read(&make(0, 1 << 18)), None);
        let mut forged = make(0, 1);
        forged[20] = 1;
        assert_eq!(Descriptor::read(&forged), None);
        assert_eq!(u32::from_le_bytes(make(0, 1)[4..8].try_into().unwrap()), 14);
        let list = [Descriptor {
            fd: 5,
            names: Names::Signalfd {
                word: SIGNALFD_NONBLOCK,
                mask: 1 << 9,
            },
        }];
        let mut out = vec![0; BLOCK_MAX];
        let len = Block::write_with(
            &mut out,
            b"/bin/x",
            b"/",
            0,
            [&b"x"[..]].into_iter(),
            [].into_iter(),
            &list,
        )
        .unwrap();
        let read = Block::read(&out[..len]).unwrap();
        assert_eq!(read.descriptors().next(), Some(list[0]));
        for slot in [
            Slot::Files,
            Slot::Data,
            Slot::Pipes,
            Slot::Terminal,
            Slot::Net,
            Slot::Layer,
        ] {
            assert!(!read.needs(slot), "{slot:?}");
        }
    }

    /// A descriptor of the layer service rides in the block and back, a file and a directory, and
    /// needs the slot Layer and no other; a forged `directory` word is refused, and the kind 12
    /// followed the kinds that were there.
    #[test]
    fn a_layer_descriptor_goes_there_and_back_and_needs_the_slot_layer() {
        for (handle, directory) in [(0x0101_0007, false), (9, true)] {
            let d = Descriptor {
                fd: 12,
                names: Names::Layer { handle, directory },
            };
            assert_eq!(Descriptor::read(&d.bytes()), Some(d));
        }
        let mut forged = Descriptor {
            fd: 3,
            names: Names::Layer {
                handle: 5,
                directory: false,
            },
        }
        .bytes();
        forged[12] = 2;
        assert_eq!(Descriptor::read(&forged), None);
        assert_eq!(u32::from_le_bytes(forged[4..8].try_into().unwrap()), 12);
        let list = [Descriptor {
            fd: 12,
            names: Names::Layer {
                handle: 5,
                directory: true,
            },
        }];
        let mut out = vec![0; BLOCK_MAX];
        let len = Block::write_with(
            &mut out,
            b"/bin/ls",
            b"/",
            0,
            [&b"ls"[..]].into_iter(),
            [].into_iter(),
            &list,
        )
        .unwrap();
        let read = Block::read(&out[..len]).unwrap();
        assert!(read.needs(Slot::Layer));
        for other in [
            Slot::Files,
            Slot::Data,
            Slot::Pipes,
            Slot::Terminal,
            Slot::Net,
        ] {
            assert!(!read.needs(other), "{other:?}");
        }
    }

    /// A descriptor of the data file service rides in the block and back, a file and a directory,
    /// and needs the slot Data and no other; a forged `directory` word is refused.
    #[test]
    fn a_data_descriptor_goes_there_and_back_and_needs_the_slot_data() {
        for (handle, directory) in [(0x0101_0007, false), (9, true)] {
            let d = Descriptor {
                fd: 12,
                names: Names::Data { handle, directory },
            };
            assert_eq!(Descriptor::read(&d.bytes()), Some(d));
        }
        let mut forged = Descriptor {
            fd: 3,
            names: Names::Data {
                handle: 5,
                directory: false,
            },
        }
        .bytes();
        forged[12] = 2;
        assert_eq!(Descriptor::read(&forged), None);
        // The word of the kind is 11 and no earlier kind changed.
        assert_eq!(u32::from_le_bytes(forged[4..8].try_into().unwrap()), 11);
        let list = [Descriptor {
            fd: 12,
            names: Names::Data {
                handle: 5,
                directory: false,
            },
        }];
        let mut out = vec![0; BLOCK_MAX];
        let len = Block::write_with(
            &mut out,
            b"/bin/ls",
            b"/",
            0,
            [&b"ls"[..]].into_iter(),
            [].into_iter(),
            &list,
        )
        .unwrap();
        let read = Block::read(&out[..len]).unwrap();
        assert!(read.needs(Slot::Data));
        for other in [
            Slot::Files,
            Slot::Pipes,
            Slot::Terminal,
            Slot::Net,
            Slot::Entropy,
        ] {
            assert!(!read.needs(other), "{other:?}");
        }
    }

    /// The descriptors ride between the current directory and the strings,
    /// each number once, and reach the start area.
    #[test]
    fn descriptors_ride_in_the_block_and_the_area() {
        let list = [
            Descriptor {
                fd: 0,
                names: Names::Input,
            },
            Descriptor {
                fd: 4,
                names: Names::File(7),
            },
            Descriptor {
                fd: 5,
                names: Names::Pipe(9),
            },
            Descriptor {
                fd: 6,
                names: Names::Terminal(0),
            },
            Descriptor {
                fd: 8,
                names: Names::Net {
                    description: 3,
                    stream: true,
                },
            },
            Descriptor {
                fd: 7,
                names: Names::Random(11),
            },
        ];
        let mut out = vec![0; BLOCK_MAX];
        let argv: [&[u8]; 1] = [b"ls"];
        let len = Block::write_with(
            &mut out,
            b"/bin/ls",
            b"/",
            0,
            argv.into_iter(),
            [].into_iter(),
            &list,
        )
        .unwrap();
        let read = Block::read(&out[..len]).unwrap();
        assert_eq!(read.descriptors().collect::<Vec<_>>(), list);
        assert_eq!(read.strings(), b"ls\0");
        assert!(read.needs(Slot::Pipes) && read.needs(Slot::Terminal) && read.needs(Slot::Files));
        assert!(read.needs(Slot::Net));
        let mut plain = vec![0; BLOCK_MAX];
        let plain_len = Block::write_with(
            &mut plain,
            b"/bin/ls",
            b"/",
            0,
            [&b"ls"[..]].into_iter(),
            [].into_iter(),
            &list[..2],
        )
        .unwrap();
        let plain = Block::read(&plain[..plain_len]).unwrap();
        assert!(!plain.needs(Slot::Pipes) && !plain.needs(Slot::Terminal));
        assert!(!plain.needs(Slot::Net));
        let mut random = vec![0; BLOCK_MAX];
        let random_len = Block::write_with(
            &mut random,
            b"/bin/ls",
            b"/",
            0,
            [&b"ls"[..]].into_iter(),
            [].into_iter(),
            &list[list.len() - 1..],
        )
        .unwrap();
        let random = Block::read(&random[..random_len]).unwrap();
        assert!(random.needs(Slot::Files) && random.needs(Slot::Entropy));
        assert!(!random.needs(Slot::Pipes) && !random.needs(Slot::Terminal));
        assert!(!plain.needs(Slot::Entropy));
        let mut twice = out[..len].to_vec();
        let at = HEADER + 7 + 1;
        twice[at + DESCRIPTOR..at + DESCRIPTOR + 4].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            Block::read(&twice),
            Err(BlockError::Malformed),
            "fd 0 twice"
        );
        let mut far = out[..len].to_vec();
        far[at..at + 4].copy_from_slice(&(FD_MAX as u32).to_le_bytes());
        assert_eq!(Block::read(&far), Err(BlockError::Malformed), "fd 1024");
        let mut last = out[..len].to_vec();
        last[at..at + 4].copy_from_slice(&(FD_MAX as u32 - 1).to_le_bytes());
        assert!(
            Block::read(&last).is_ok(),
            "fd 1023 is the last of the table"
        );
        let mut area = vec![0; area_len(&read)];
        write_area(&mut area, START_AREA, &read, 0, [0; SLOTS], &[]).unwrap();
        let start = Start::read(&area).unwrap();
        assert_eq!(start.descriptor_count as usize, list.len());
        let at = (start.descriptors - START_AREA) as usize;
        let back: Vec<_> = area[at..at + list.len() * DESCRIPTOR]
            .as_chunks::<DESCRIPTOR>()
            .0
            .iter()
            .filter_map(|chunk| Descriptor::read(chunk))
            .collect();
        assert_eq!(back, list);
    }

    /// What an exec carries reaches the start area; a spawn's block
    /// carries zeros.
    #[test]
    fn an_exec_carries_its_pending_signals_timers_and_alarm() {
        let mut out = vec![0xFF; BLOCK_MAX];
        let len = block(&mut out, &[b"ls"], &[]);
        assert_eq!(
            Block::read(&out[..len]).unwrap().carried,
            Carried::default()
        );
        let carried = Carried {
            pending: 1 << 9,
            timers: 3,
            alarm: 12_345,
        };
        Block::carry(&mut out[..len], carried).unwrap();
        let read = Block::read(&out[..len]).unwrap();
        assert_eq!(read.carried, carried);
        let mut area = vec![0; area_len(&read)];
        write_area(&mut area, START_AREA, &read, 0, [0; SLOTS], &[]).unwrap();
        let start = Start::read(&area).unwrap();
        assert_eq!(
            (start.pending, start.timers, start.alarm),
            (1 << 9, 3, 12_345)
        );
    }

    /// The memory map the loader hands over reaches the start area: each
    /// entry with its address, pages, access and handle, inside the area and
    /// before the strings; MAP_ENTRIES at most.
    #[test]
    fn the_memory_map_rides_in_the_start_area() {
        use abi::Access;
        let mut out = vec![0; BLOCK_MAX];
        let len = block(&mut out, &[b"ls", b"-l"], &[b"X=1"]);
        let read = Block::read(&out[..len]).unwrap();
        let entry = |i: u32, access| MapEntry {
            address: 0x1000 * (i as u64 + 1),
            pages: i + 1,
            access,
            handle: 40 + i as u64,
            lazy: i == 7,
        };
        let list = [
            entry(0, Access::ReadExec),
            entry(1, Access::Read),
            entry(2, Access::ReadWrite),
            entry(3, Access::ReadWrite),
            entry(4, Access::ReadWrite),
            entry(5, Access::ReadExec),
            entry(6, Access::Read),
            entry(7, Access::ReadWrite),
        ];
        let mut area = vec![0xAA; area_len(&read)];
        write_area(&mut area, START_AREA, &read, 0, [0; SLOTS], &list).unwrap();
        let start = Start::read(&area).unwrap();
        assert_eq!(start.map_count as usize, MAP_ENTRIES);
        let at = (start.map - START_AREA) as usize;
        assert!(at + MAP_ENTRIES * MAP_ENTRY <= (start.cwd - START_AREA) as usize);
        let back: Vec<_> = area[at..at + MAP_ENTRIES * MAP_ENTRY]
            .as_chunks::<MAP_ENTRY>()
            .0
            .iter()
            .filter_map(MapEntry::read)
            .collect();
        assert_eq!(back, list);
        let mut few = vec![0; area_len(&read)];
        write_area(&mut few, START_AREA, &read, 0, [0; SLOTS], &list[..3]).unwrap();
        assert_eq!(Start::read(&few).unwrap().map_count, 3);
        let mut too_many = list.to_vec();
        too_many.push(entry(8, Access::Read));
        assert_eq!(
            write_area(&mut area, START_AREA, &read, 0, [0; SLOTS], &too_many),
            Err(BlockError::Malformed)
        );
        let mut bytes = list[0].to_bytes();
        bytes[8..12].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(MapEntry::read(&bytes), None, "no pages");
        let mut bytes = list[0].to_bytes();
        bytes[12..16].copy_from_slice(&7u32.to_le_bytes());
        assert_eq!(MapEntry::read(&bytes), None, "W and X together");
        assert!(
            list[7].lazy && !list[6].lazy,
            "the flag rides with its entry"
        );
        let mut bytes = list[6].to_bytes();
        bytes[12..16].copy_from_slice(&(Access::Read.raw() as u32 | MAP_LAZY).to_le_bytes());
        assert_eq!(MapEntry::read(&bytes), None, "a lazy part is ReadWrite");
        let mut bytes = list[7].to_bytes();
        bytes[12..16].copy_from_slice(&(Access::ReadWrite.raw() as u32).to_le_bytes());
        assert!(
            !MapEntry::read(&bytes).unwrap().lazy,
            "no bit, no lazy part"
        );
    }

    fn region(address: u64, pages: u32, access: abi::Access) -> Region {
        Region {
            address,
            pages,
            access,
            offset: 0,
            shared: false,
            image: false,
            lazy: false,
        }
    }

    /// The regions of a program from a file: its code, read-only data and
    /// data, three chunks of the heap, its start area and its stack.
    fn program() -> Vec<Region> {
        use abi::Access::{Read, ReadExec, ReadWrite};
        vec![
            region(0x20_0000, 16, ReadExec),
            region(0x21_0000, 4, Read),
            region(0x22_0000, 2, ReadWrite),
            region(0x1000_0000, 16, ReadWrite),
            region(0x1001_0000, 32, ReadWrite),
            region(0x1003_0000, 16, ReadWrite),
            region(START_AREA, 1, ReadWrite),
            region(abi::INIT_STACK_TOP - STACK_MIN, 16, ReadWrite),
        ]
    }

    fn fork(regions: usize) -> Fork {
        Fork {
            pc: 0x20_0100,
            sp: abi::INIT_STACK_TOP - 0x400,
            transfer: 0x22_0100,
            regions: regions as u32,
            required_mask: 0,
        }
    }

    /// Regions takes memory objects with MAP_READ alone.
    #[test]
    fn a_region_comes_from_a_readable_memory_object() {
        use abi::{ObjectKind, Rights};
        assert!(region_object(
            ObjectKind::Memory,
            Rights::MAP_READ | Rights::TRANSFER
        ));
        for (kind, rights) in [
            (ObjectKind::DeviceWindow, Rights::MAP_READ),
            (ObjectKind::Channel, Rights::MAP_READ),
            (ObjectKind::Process, Rights::MAP_READ),
            (ObjectKind::Memory, Rights::MAP_WRITE | Rights::TRANSFER),
            (ObjectKind::Unknown(9), Rights::MAP_READ),
        ] {
            assert!(!region_object(kind, rights), "{kind:?}");
        }
    }

    /// Fork round-trips; no regions or more than REGIONS_MAX are refused.
    #[test]
    fn fork_round_trips_and_counts_its_regions() {
        let f = fork(8);
        let mut w = Writer::new();
        f.write(&mut w).unwrap();
        assert_eq!(Fork::read(Reader::new(w.as_bytes())), Ok(f));
        for n in [0, REGIONS_MAX + 1] {
            let mut w = Writer::new();
            fork(n).write(&mut w).unwrap();
            assert_eq!(Fork::read(Reader::new(w.as_bytes())), Err(Status::BadSize));
        }
        let mut w = Writer::new();
        region(0x1000, 1, abi::Access::Read).write(&mut w).unwrap();
        let mut bytes = w.as_bytes().to_vec();
        bytes[12] = 7;
        assert_eq!(
            Region::read(&mut Reader::new(&bytes)),
            Err(Status::BadSize),
            "W and X together"
        );
    }

    /// The network and package slots are given slots: their bits are in the
    /// required mask, and all nine given slots go in three Handles of at
    /// most four.
    #[test]
    fn the_net_and_package_slots_are_given_with_the_others() {
        assert_ne!(Slot::GIVEN_MASK & (1 << 12), 0);
        assert_ne!(Slot::GIVEN_MASK & (1 << 13), 0);
        assert_eq!(Slot::given(12), Some(Slot::Net));
        assert_eq!(Slot::given(13), Some(Slot::Packages));
        assert_eq!(Slot::given(14), Some(Slot::Data));
        assert_eq!(Slot::given(15), Some(Slot::Layer));
        assert_eq!(Slot::given(16), None);
        assert_ne!(Slot::GIVEN_MASK & (1 << 14), 0);
        assert_ne!(Slot::GIVEN_MASK & (1 << 15), 0);
        assert_eq!(Slot::GIVEN[Slot::GIVEN.len() - 1], Slot::Layer);
        assert_eq!((Slot::Layer as usize) + 1, SLOTS);
        assert_eq!(SLOTS, 16);
        assert_eq!((VERSION, START_VERSION), (11, 12));
        for (n, ok) in [(15, true), (16, false)] {
            let mut w = Writer::new();
            w.u32(n).unwrap();
            assert_eq!(
                handle_slots(Reader::new(w.as_bytes()), 1).is_ok(),
                ok,
                "slot {n}"
            );
        }
        let slots = Slot::GIVEN.map(|slot| slot as u32);
        for half in slots.chunks(abi::MESSAGE_HANDLES) {
            let mut w = Writer::new();
            for s in half {
                w.u32(*s).unwrap();
            }
            let got = handle_slots(Reader::new(w.as_bytes()), half.len()).unwrap();
            assert_eq!(got.iter().flatten().count(), half.len());
        }
        for stream in [false, true] {
            let d = Descriptor {
                fd: 3,
                names: Names::Net {
                    description: 0x1_2345,
                    stream,
                },
            };
            assert_eq!(Descriptor::read(&d.bytes()), Some(d));
        }
        // A number up to 1 023 is carried; a stream word beyond 1 is refused.
        let high = Descriptor {
            fd: FD_MAX as u32 - 1,
            names: Names::Output,
        };
        assert_eq!(Descriptor::read(&high.bytes()), Some(high));
        let over = Descriptor {
            fd: FD_MAX as u32,
            names: Names::Output,
        };
        assert_eq!(Descriptor::read(&over.bytes()), None);
        let mut odd = Descriptor {
            fd: 3,
            names: Names::Net {
                description: 1,
                stream: true,
            },
        }
        .bytes();
        odd[12] = 2;
        assert_eq!(Descriptor::read(&odd), None);
    }

    /// Required sessions are declared independently of offered Handles.
    #[test]
    fn fork_accepts_only_given_session_bits() {
        for mask in core::iter::once(0)
            .chain(core::iter::once(Slot::GIVEN_MASK))
            .chain(Slot::GIVEN.map(Slot::bit))
        {
            let f = Fork {
                required_mask: mask,
                ..fork(8)
            };
            let mut w = Writer::new();
            f.write(&mut w).unwrap();
            assert_eq!(Fork::read(Reader::new(w.as_bytes())), Ok(f));
        }
        for mask in [
            Slot::Process.bit(),
            Slot::Thread.bit(),
            Slot::Posix.bit(),
            Slot::PosixId.bit(),
            Slot::Console.bit(),
            1 << SLOTS,
            u32::MAX,
        ] {
            let mut w = Writer::new();
            Fork {
                required_mask: mask,
                ..fork(8)
            }
            .write(&mut w)
            .unwrap();
            assert_eq!(Fork::read(Reader::new(w.as_bytes())), Err(Status::BadSize));
        }
    }

    /// libc.so has its own room beside the program's, whole in the edge of
    /// neither and apart from the heap.
    #[test]
    fn the_library_room_is_its_own() {
        use abi::Access::{Read, ReadExec, ReadWrite};
        assert_eq!(LIBRARY_BASE, LIBRARY_ROOM.start);
        const { assert!(PROGRAM_ROOM.end <= LIBRARY_ROOM.start && LIBRARY_ROOM.end <= HEAP_ROOM.start) };
        assert!(!PROGRAM_ROOM.contains(&LIBRARY_BASE));
        assert_eq!(room_of(&region(0x0400_0000, 4, ReadExec)), Some(1));
        assert_eq!(room_of(&region(0x0430_0000, 4, Read)), Some(1));
        assert_eq!(room_of(&region(0x07FF_F000, 1, ReadWrite)), Some(1));
        assert_eq!(
            room_of(&region(0x07FF_F000, 2, ReadWrite)),
            None,
            "past the room"
        );
        assert_eq!(
            room_of(&region(0x03FF_F000, 2, ReadWrite)),
            None,
            "across the low edge"
        );
        assert_eq!(
            room_of(&region(0x0800_0000, 1, ReadWrite)),
            None,
            "right after"
        );
        let mut held = Vec::new();
        for r in [
            region(0x0400_0000, 4, ReadExec),
            region(0x0410_0000, 2, Read),
            region(0x0420_0000, 3, ReadWrite),
        ] {
            assert_eq!(admit(&held, &r), Ok(()), "{r:?}");
            held.push(r);
        }
        assert_eq!(LIBRARY_PATH, b"/lib/libc.so");
        assert_eq!(INTERP, b"/lib/ld.so");
    }

    /// The map has room for the three segments of the program, those of
    /// libc.so, the stack and the area; the dynamic flag is its own bit.
    #[test]
    fn the_start_constants_of_a_dynamic_program() {
        assert_eq!((START_VERSION, MAP_ENTRIES, AUXV_PAIRS), (12, 8, 10));
        assert_eq!(SECURE & DYNAMIC, 0);
        assert_eq!(DYNAMIC, 2);
        let mut out = vec![0; BLOCK_MAX];
        let len = block(&mut out, &[b"a"], &[]);
        let read = Block::read(&out[..len]).unwrap();
        assert!(area_len(&read) as u64 <= AREA_MAX);
        let mut area = vec![0; area_len(&read)];
        write_area(
            &mut area,
            START_AREA,
            &read,
            SECURE | DYNAMIC,
            [0; SLOTS],
            &[],
        )
        .unwrap();
        assert_eq!(Start::read(&area).unwrap().flags, 3);
        // The area of the old version does not read.
        area[8..12].copy_from_slice(&4u32.to_le_bytes());
        assert!(Start::read(&area).is_none());
    }

    /// AT_RANDOM: 16 bytes in the header, at the address the vector gives,
    /// with the flag; an area with none has zeros and no flag.
    #[test]
    fn random_bytes_lie_in_the_header_with_a_flag() {
        let mut out = vec![0; BLOCK_MAX];
        let len = block(&mut out, &[b"a"], &[]);
        let read = Block::read(&out[..len]).unwrap();
        let mut area = vec![0; area_len(&read)];
        write_area(&mut area, START_AREA, &read, SECURE, [0; SLOTS], &[]).unwrap();
        let before = Start::read(&area).unwrap();
        assert_eq!((before.flags & RANDOM, before.random), (0, [0; 16]));
        let bytes: [u8; 16] = core::array::from_fn(|i| 0xa0 + i as u8);
        assert!(set_random(&mut area, &bytes));
        let after = Start::read(&area).unwrap();
        assert_eq!(after.random, bytes);
        assert_eq!(after.flags, SECURE | RANDOM);
        let at = (RANDOM_AT - START_AREA) as usize;
        assert_eq!(&area[at..at + 16], &bytes);
        // Nothing else of the header moved.
        assert_eq!(
            (after.argc, after.cwd, after.stack),
            (before.argc, before.cwd, before.stack)
        );
        assert!(!set_random(&mut area[..START_SIZE - 1], &bytes));
    }

    /// The vector of a dynamic program: the keys in the order the start
    /// reads them, the last pair AT_NULL, as many pairs as the area holds.
    #[test]
    fn the_dynamic_vector_is_in_order() {
        let pairs = dynamic_auxv(0x20_0040, 56, 7, true, 0x0440_0000, true);
        let keys: Vec<u64> = pairs.iter().map(|p| p.0).collect();
        assert_eq!(keys, [3, 4, 5, 6, 23, 7, 0x7374_0001, 51, 25, 0]);
        assert_eq!(pairs[7].1, 16384);
        assert_eq!(pairs[8].1, RANDOM_AT);
        // Without the bytes the pair is AT_NULL, and the vector ends there.
        let none = dynamic_auxv(0x20_0040, 56, 7, true, 0x0440_0000, false);
        assert_eq!(none[7], (51, 16384));
        assert_eq!((none[8], none[9]), ((0, 0), (0, 0)));
        assert_eq!(pairs.last(), Some(&(auxv::AT_NULL, 0)));
        assert_eq!(pairs[0].1, 0x20_0040);
        assert_eq!((pairs[1].1, pairs[2].1, pairs[3].1), (56, 7, 4096));
        assert_eq!(
            (pairs[4].1, pairs[5].1, pairs[6].1),
            (1, LIBRARY_BASE, 0x0440_0000)
        );
        assert_eq!(
            dynamic_auxv(0, 56, 1, false, 0, false)[4],
            (auxv::AT_SECURE, 0)
        );
        assert_eq!(pairs.len(), AUXV_PAIRS);
        // The vector fits the words the area reserves for it.
        let mut out = vec![0; BLOCK_MAX];
        let len = block(&mut out, &[b"a"], &[b"B=c"]);
        let read = Block::read(&out[..len]).unwrap();
        let mut area = vec![0; area_len(&read)];
        write_area(&mut area, START_AREA, &read, DYNAMIC, [0; SLOTS], &[]).unwrap();
        let start = Start::read(&area).unwrap();
        let end = (start.auxv - START_AREA) as usize + 16 * AUXV_PAIRS;
        assert!(end <= (start.map - START_AREA) as usize);
    }

    /// A copy takes regions inside the rooms of a program alone, each apart
    /// from the others, REGIONS_MAX at most.
    #[test]
    fn a_copy_takes_regions_of_the_layout_alone() {
        use abi::Access::{Read, ReadWrite};
        let mut held = Vec::new();
        for r in program() {
            assert_eq!(admit(&held, &r), Ok(()), "{r:?}");
            held.push(r);
        }
        let refused = [
            region(0x22_1000, 1, ReadWrite),               // meets the data
            region(0x1000_8000, 4, ReadWrite),             // inside a chunk
            region(0x0FFF_F000, 2, ReadWrite),             // across the heap's edge
            region(0x4FFF_F000, 2, ReadWrite),             // across its far edge, 1 GiB on
            region(LOADER_BASE, 1, Read),                  // the loader's region
            region(LOADER_BASE + (8 << 20), 1, ReadWrite), // its window
            region(0x0D00_0000, 1, ReadWrite),             // the page of the record
            region(0x0E00_0000, 1, Read),                  // the clock's page
            region(0x0200_0000, 1, ReadWrite),             // a buffer of a thread
            region(abi::INIT_MSGBUF, 1, ReadWrite),        // the main buffer
            region(0x6000_0000, 1, ReadWrite),             // the window of spawn
            region(0x1F_F800, 1, ReadWrite),               // off a page
            region(0x1F00_0000, u32::MAX, ReadWrite),      // past the heap
            region(!0xFFF, 2, ReadWrite),                  // wraps
        ];
        for r in refused {
            assert_eq!(admit(&held, &r), Err(Status::BadSize), "{r:?}");
        }
        // The heap's room is the 1 GiB of a process with a big quota: the
        // objects the layer puts at the top of it are copied too.
        for r in [
            region(0x3000_0000, 1, ReadWrite),
            region(0x4C00_0000, 4096, ReadWrite),
            region(0x4FFF_F000, 1, ReadWrite),
        ] {
            assert_eq!(admit(&held, &r), Ok(()), "{r:?}");
        }
        let mut full: Vec<_> = (0..REGIONS_MAX as u64)
            .map(|i| region(0x1000_0000 + i * 0x1000, 1, ReadWrite))
            .collect();
        let last = full.pop().unwrap();
        assert_eq!(admit(&full, &last), Ok(()));
        full.push(last);
        assert_eq!(
            admit(&full, &region(0x1100_0000, 1, ReadWrite)),
            Err(Status::BadSize),
            "a region past REGIONS_MAX"
        );
    }

    /// The copy goes on in code, on a stack and with a transfer in writable
    /// regions it took, once all of them came.
    #[test]
    fn a_copy_jumps_into_code_with_a_stack_it_took() {
        let held = program();
        assert_eq!(check_fork(&fork(held.len()), &held), Ok(()));
        // The stack pointer at the top of the stack is in it.
        let top = Fork {
            sp: abi::INIT_STACK_TOP,
            ..fork(held.len())
        };
        assert_eq!(check_fork(&top, &held), Ok(()));
        let bad = [
            ("a region missing", fork(held.len() + 1)),
            (
                "pc in data",
                Fork {
                    pc: 0x22_0000,
                    ..fork(held.len())
                },
            ),
            (
                "pc in read-only data",
                Fork {
                    pc: 0x21_0000,
                    ..fork(held.len())
                },
            ),
            (
                "pc off an instruction",
                Fork {
                    pc: 0x20_0102,
                    ..fork(held.len())
                },
            ),
            (
                "sp in code",
                Fork {
                    sp: 0x20_0100,
                    ..fork(held.len())
                },
            ),
            (
                "sp nowhere",
                Fork {
                    sp: 0x3000_0000,
                    ..fork(held.len())
                },
            ),
            (
                "sp at the bottom of the stack",
                Fork {
                    sp: abi::INIT_STACK_TOP - STACK_MIN,
                    ..fork(held.len())
                },
            ),
            (
                "sp unaligned",
                Fork {
                    sp: abi::INIT_STACK_TOP - 0x408,
                    ..fork(held.len())
                },
            ),
            (
                "transfer across the data's end",
                Fork {
                    transfer: 0x22_2000 - 64,
                    ..fork(held.len())
                },
            ),
            (
                "transfer in read-only data",
                Fork {
                    transfer: 0x21_0000,
                    ..fork(held.len())
                },
            ),
            (
                "transfer unaligned",
                Fork {
                    transfer: 0x22_0104,
                    ..fork(held.len())
                },
            ),
        ];
        for (what, f) in bad {
            assert_eq!(check_fork(&f, &held), Err(Status::BadSize), "{what}");
        }
    }

    /// Adjacent writable regions make one object; code, read-only data and
    /// regions apart make their own.
    #[test]
    fn adjacent_writable_regions_are_one_object() {
        let held = program();
        let objects: Vec<_> = groups(&held).collect();
        assert_eq!(objects, [0..1, 1..2, 2..3, 3..6, 6..7, 7..8]);
        assert_eq!(groups(&[]).count(), 0);
        use abi::Access::ReadExec;
        let code = [region(0x1000, 1, ReadExec), region(0x2000, 1, ReadExec)];
        assert_eq!(groups(&code).collect::<Vec<_>>(), [0..1, 1..2]);
    }

    /// The transfer carries the child's handles and its map.
    #[test]
    fn the_transfer_round_trips() {
        use abi::Access;
        let map: Vec<_> = (0..REGIONS_MAX as u64)
            .map(|i| ForkEntry {
                address: 0x1000_0000 + i * 0x1000,
                pages: 1,
                access: if i % 3 == 0 {
                    Access::None
                } else {
                    Access::ReadWrite
                },
                handle: 100 + i,
                offset: i as u32,
                continues: i % 2 == 1,
                shared: i % 5 == 0,
                image: false,
                lazy: false,
            })
            .collect();
        let handles = [1, 2, 3, 4, 5, 0, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        let mut out = vec![0xAA; TRANSFER_SIZE];
        write_transfer(&mut out, handles, &map).unwrap();
        let t = Transfer::read(&out).unwrap();
        assert_eq!(t.handles, handles);
        assert_eq!(t.map().collect::<Vec<_>>(), map);
        assert!(write_transfer(&mut out[..TRANSFER_SIZE - 1], handles, &map).is_err());
        let mut more = map.clone();
        more.push(map[0]);
        assert!(write_transfer(&mut out, handles, &more).is_err());
        write_transfer(&mut out, handles, &map[..2]).unwrap();
        assert_eq!(Transfer::read(&out).unwrap().map().count(), 2);
        out[0] = b'x';
        assert_eq!(Transfer::read(&out), None);
    }

    /// An entry of a transfer with the image flag comes with Read or
    /// ReadExec and not shared; anything else is refused as for a region.
    #[test]
    fn an_image_entry_is_read_only_and_not_shared() {
        let entry = |access, shared| ForkEntry {
            address: 0x20_0000,
            pages: 2,
            access,
            handle: 9,
            offset: 0,
            continues: false,
            shared,
            image: true,
            lazy: false,
        };
        for ok in [
            entry(abi::Access::Read, false),
            entry(abi::Access::ReadExec, false),
        ] {
            assert_eq!(ForkEntry::read(&ok.to_bytes()), Some(ok));
        }
        for bad in [
            entry(abi::Access::ReadWrite, false),
            entry(abi::Access::None, false),
            entry(abi::Access::Read, true),
        ] {
            assert_eq!(ForkEntry::read(&bad.to_bytes()), None);
        }
    }

    /// A region of Regions carries its offset and whether it is shared; an
    /// unknown flag is refused.
    #[test]
    fn a_region_carries_offset_and_sharing() {
        let r = Region {
            address: 0x1100_0000,
            pages: 3,
            access: abi::Access::None,
            offset: 5,
            shared: true,
            image: false,
            lazy: false,
        };
        let mut w = Writer::new();
        r.write(&mut w).unwrap();
        let bytes = w.as_bytes().to_vec();
        assert_eq!(bytes.len(), REGION);
        assert_eq!(Region::read(&mut Reader::new(&bytes)), Ok(r));
        let mut bad = bytes.clone();
        bad[20] = 8;
        assert!(Region::read(&mut Reader::new(&bad)).is_err());
        // An image comes with Read or ReadExec and not shared.
        let image = |access, shared| Region {
            access,
            shared,
            image: true,
            ..r
        };
        for ok in [
            image(abi::Access::Read, false),
            image(abi::Access::ReadExec, false),
        ] {
            let mut w = Writer::new();
            ok.write(&mut w).unwrap();
            assert_eq!(Region::read(&mut Reader::new(w.as_bytes())), Ok(ok));
        }
        for bad in [
            image(abi::Access::ReadWrite, false),
            image(abi::Access::None, false),
            image(abi::Access::Read, true),
        ] {
            let mut w = Writer::new();
            bad.write(&mut w).unwrap();
            assert_eq!(
                Region::read(&mut Reader::new(w.as_bytes())),
                Err(Status::BadSize)
            );
        }
        // An image never joins a group.
        assert!(!groupable(&image(abi::Access::Read, false)));
        // Shared and no-access regions group as the table says.
        let held = [
            region(0x1000, 1, abi::Access::ReadWrite),
            region(0x2000, 1, abi::Access::None),
            Region {
                shared: true,
                ..region(0x3000, 1, abi::Access::ReadWrite)
            },
            region(0x4000, 1, abi::Access::ReadWrite),
        ];
        assert_eq!(groups(&held).collect::<Vec<_>>(), [0..2, 2..3, 3..4]);
    }
}

#[cfg(test)]
mod terminal_tests {
    use super::*;

    fn open(token: u32) -> TerminalAction {
        TerminalAction {
            token,
            kind: 2,
            number: 0,
            flags: 2 | 0o400,
        }
    }
    fn close(token: u32) -> TerminalAction {
        TerminalAction {
            token,
            kind: TERMINAL_CLOSE,
            number: 0,
            flags: 0,
        }
    }

    #[test]
    fn packets_validate_before_effects_and_preserve_order() {
        let plan = TerminalPlan::default();
        assert_eq!(
            plan.validate(&[open(0), close(0), open(1)], 0)
                .unwrap()
                .live,
            2
        );
        assert_eq!(plan.validate(&[open(0), open(0)], 0), Err(Status::BadSize));
        let first = plan.validate(&[open(0)], 0).unwrap();
        assert_eq!(
            first.validate(&[close(0), open(0)], 0),
            Err(Status::BadSize)
        );
        assert_eq!(first.live, 1);
        assert_eq!(first.validate(&[close(0)], 1), Err(Status::BadSize));
        let bad = TerminalAction {
            flags: u32::MAX,
            ..open(1)
        };
        assert_eq!(first.validate(&[close(0), bad], 0), Err(Status::BadSize));
        assert_eq!(first.live, 1);
        let opens: Vec<_> = (0..32).map(open).collect();
        let closes: Vec<_> = (0..32).map(close).collect();
        let full = plan
            .validate(&opens, 0)
            .unwrap()
            .validate(&closes, 0)
            .unwrap();
        assert_eq!((full.count, full.live), (64, 0));
        assert_eq!(full.validate(&[open(0)], 0), Err(Status::BadSize));
        assert_eq!(plan.validate(&[open(0); 33], 0), Err(Status::BadSize));
    }

    #[test]
    fn every_pending_alias_is_rewritten_and_cannot_reach_start() {
        let mut bytes = [0; 512];
        let descriptors = [
            Descriptor {
                fd: 0,
                names: Names::PendingTerminal(7),
            },
            Descriptor {
                fd: 2,
                names: Names::PendingTerminal(7),
            },
            Descriptor {
                fd: 3,
                names: Names::PendingTerminal(8),
            },
        ];
        let len = Block::write_with(
            &mut bytes,
            b"/bin/ash",
            b"/",
            0,
            [b"ash".as_slice()].into_iter(),
            [].into_iter(),
            &descriptors,
        )
        .unwrap();
        let block = Block::read(&bytes[..len]).unwrap();
        assert!(block.needs(Slot::Terminal));
        assert_eq!(block.pending_terminals(), (1 << 7) | (1 << 8));
        let mut area = vec![0; area_len(&block)];
        assert_eq!(
            write_area(&mut area, START_AREA, &block, 0, [0; SLOTS], &[]),
            Err(BlockError::Malformed)
        );
        Block::replace_terminal(&mut bytes[..len], 7, 0x80000112).unwrap();
        let names: Vec<_> = Block::read(&bytes[..len])
            .unwrap()
            .descriptors()
            .map(|d| d.names)
            .collect();
        assert_eq!(
            names,
            [
                Names::Terminal(0x80000112),
                Names::Terminal(0x80000112),
                Names::PendingTerminal(8)
            ]
        );
        Block::replace_terminal(&mut bytes[..len], 8, 0x123).unwrap();
        let block = Block::read(&bytes[..len]).unwrap();
        assert_eq!(block.pending_terminals(), 0);
        write_area(&mut area, START_AREA, &block, 0, [0; SLOTS], &[]).unwrap();
    }
}

#[cfg(test)]
mod fifo_identity_tests {
    use super::*;
    fn fifo(fd: u32) -> Descriptor {
        Descriptor {
            fd,
            names: Names::Fifo {
                packed: 1074
                    | (8191 << proto_fs::OPEN_DESCRIPTION_SHIFT)
                    | (127 << proto_fs::FIFO_TICKET_SHIFT),
                ram_generation: 0x1234567800000001,
                pipe_generation: 0xabcdef1200000001,
            },
        }
    }
    #[test]
    fn fifo_inheritance_requires_both_sessions_and_full_generations() {
        let descriptor = fifo(31);
        let bytes = descriptor.bytes();
        assert_eq!(bytes.len(), 28);
        assert_eq!(Descriptor::read(&bytes), Some(descriptor));
        assert_eq!(Descriptor::read(&bytes[..27]), None);
        for range in [12..20, 20..28] {
            let mut malformed = bytes;
            malformed[range].fill(0);
            assert_eq!(Descriptor::read(&malformed), None);
        }
        let mut changed = bytes;
        changed[19] ^= 1;
        assert_ne!(Descriptor::read(&changed), Some(descriptor));
        let mut changed = bytes;
        changed[27] ^= 1;
        assert_ne!(Descriptor::read(&changed), Some(descriptor));
        let mut ordinary = Descriptor {
            fd: 3,
            names: Names::File(3),
        }
        .bytes();
        ordinary[20] = 1;
        assert_eq!(Descriptor::read(&ordinary), None);
        let mut block = [0; BLOCK_MAX];
        let descriptors = core::array::from_fn::<_, 32, _>(|fd| fifo(fd as u32));
        let size = Block::write_with(
            &mut block,
            b"/bin/fifo",
            b"/",
            0,
            [&b"fifo"[..]].into_iter(),
            [].into_iter(),
            &descriptors,
        )
        .unwrap();
        let read = Block::read(&block[..size]).unwrap();
        assert!(read.needs(Slot::Files));
        assert!(read.needs(Slot::Pipes));
        assert!(!read.needs(Slot::Terminal));
        assert_eq!(read.descriptors().count(), 32);
        for (actual, expected) in read.descriptors().zip(descriptors) {
            assert_eq!(actual, expected);
        }
        assert_eq!(DESCRIPTOR * DESCRIPTORS, 1792);
    }

    #[test]
    fn a_lazy_region_is_private_and_stays_its_own_group() {
        let lazy = Region {
            address: 0x1000_0000,
            pages: 32,
            access: abi::Access::ReadWrite,
            offset: 0,
            shared: false,
            image: false,
            lazy: true,
        };
        let mut w = proto_wire::Writer::new();
        lazy.write(&mut w).unwrap();
        assert_eq!(Region::read(&mut Reader::new(w.as_bytes())), Ok(lazy));
        for bad in [
            Region {
                shared: true,
                ..lazy
            },
            Region {
                image: true,
                access: abi::Access::Read,
                ..lazy
            },
        ] {
            let mut w = proto_wire::Writer::new();
            bad.write(&mut w).unwrap();
            assert!(Region::read(&mut Reader::new(w.as_bytes())).is_err());
        }
        // Next to a private writable region of the heap it takes no part in its object.
        let heap = Region {
            address: lazy.end(),
            lazy: false,
            ..lazy
        };
        assert!(!groupable(&lazy) && groupable(&heap));
        let regions = [lazy, heap];
        assert_eq!(groups(&regions).collect::<Vec<_>>(), vec![0..1, 1..2]);
        let entry = ForkEntry {
            address: lazy.address,
            pages: 32,
            access: abi::Access::ReadWrite,
            handle: 7,
            offset: 0,
            continues: false,
            shared: false,
            image: false,
            lazy: true,
        };
        assert_eq!(ForkEntry::read(&entry.to_bytes()), Some(entry));
    }
}
