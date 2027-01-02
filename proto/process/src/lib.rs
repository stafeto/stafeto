// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Process protocol v22 (spec 2, section 3.1). The service creates every
//! POSIX process itself, so that a record comes with its process and goes
//! only with the notification of its end. The label of a session names
//! the caller's record (`Label`), never the body.
//!
//! Through the service's channel with no label, which only the service's
//! own threads and init hold: Create, body `Create` (`Create::write`) and
//! two handles, the start channel init gave (B) and the witness, which the
//! service closes once the process ended (proto_init ADOPT); the service makes the
//! record, its exit place and the process, and replies status u32, pid
//! u32, label u64 with three handles: the process (MANAGE, DUPLICATE,
//! TRANSFER) for the load, the record's session, and its identity session
//! (SEND, TRANSFER, DUPLICATE). Loaded, body label
//! u64 and one handle, the first thread (MANAGE), the router of the
//! process's signals: the process was loaded and runs; reply its status.
//! Abandon, body label u64 (0 for no record): the process, if any, is
//! killed, and the record goes with its end; reply its status.
//!
//! WaitStart, WaitTake and WaitCancel, through a session: wait for a child
//! in two steps (proto_wire::long, spec 2, 3.4). WaitStart: body
//! `WaitStart`; READY with a `WaitResult` when a child's state is there
//! (or none is, for WNOHANG, or there is no such child), WAIT k otherwise.
//! WaitTake: body k u64 and a copy of the caller's channel with NOTIFY,
//! labelled k: READY or ARMED, then bit 0 through the copy once a child of
//! the selector ended. WaitCancel: body k u64: READY or CANCELLED.
//! WaitAbandon: body k u64: CANCELLED; the wait is over and takes no child's state.
//!
//! Kill, through a session: body pid i32 as a u32 and signal u32 (0 to
//! 64); pid > 0 names a process, 0 the sender's group, -1 every process
//! but the sender's the sender may signal, < -1 the group -pid; the
//! reply, once the signal is there or the walk of a group or of every
//! process is over (one step at a time, in the service's loop), is its
//! status: NO_PROCESS for none found, PERMISSION when none took it,
//! INVALID for a signal past 64 and for the stop signals until stops come
//! (5e), AGAIN while another walk of the sender's record is on. Router, through a
//! session: no body and one handle, the thread (MANAGE) whose entry the
//! service asks for once it set a signal on the page, in place of the
//! first thread; reply its status.
//!
//! The identity session of a record (label bit 62, `Label::identity`) is
//! a copy of a channel of the service that no loop serves, with NOTIFY,
//! TRANSFER and DUPLICATE: the service gives it with Create, init
//! puts it in the process's start data under `posix-id`, and the process
//! gives a copy to a service it asks something of, such as the clock. It
//! carries no request: it proves who brought it. Through a notary session
//! (a label with NOTARY and no bit 63, which only init gives, on CONNECT,
//! to the services of its table's VOUCHERS): Vouch, no body and one
//! handle, a copy a client gave; the kernel tells the service the copy's
//! label (object_info LABEL, which answers the owner of the channel alone,
//! O(1)), so a channel of anyone else proves nothing (PERMISSION); the reply
//! (`WhoReply`) is that record's PID, its six credentials and the
//! generation of its credentials and its ceiling. ShareHeld (`ShareHeld`):
//! does the record the Vouch named hold the shared object of a key (a
//! file's or an anonymous one's), and for writing; the reply is the status
//! and `Held`, STALE when the record's generation moved on. Register, no body; the reply is a copy
//! of the page of the credentials generations with MAP_READ and TRANSFER
//! (`GENERATIONS_SIZE` bytes, a u64 per record index, which the service
//! raises with Release before it answers a Change and when it makes a
//! record): the voucher remembers an answer with the generation and asks
//! again only when the page's word of the record moved. Nothing else is
//! asked through a notary session, and a record's session asks neither.
//!
//! SetPgid: pid u32 (0 for the caller) and pgid u32 (0 for the target's
//! PID); reply its status: NO_PROCESS, PERMISSION, ACCESS. SetSid: no
//! body; reply status u32 and the new session's number u32 (the PID);
//! PERMISSION for a leader of a group. GetPgid and GetSid: pid u32 (0 for
//! the caller); reply status u32 and the number u32; NO_PROCESS. The page
//! carries the caller's own group and session, which it reads without a
//! call.
//!
//! The page of the record (`Page`) lies at PAGE_ADDRESS of the process,
//! the service's to write but for the fields the process writes.
//!
//! SpawnStart, through a session (spec 2, 3.2; 5c): body `SpawnStart`.
//! The service makes the child's record (LOADING), its process with the
//! loader mapped in the loader's region (proto_loader) and the loader's
//! session in entry 0, and starts the loader at the caller's level; the
//! reply waits for the loader's Boot: status u32, the child's PID u32 and
//! one handle, the parent's copy of the loader's start channel C. AGAIN
//! while a spawn of the record waits, past CHILDREN_MAX children or the
//! user's share of records; AGAIN_PLACE with no place of the loaders free
//! for the caller (ForkStart and ExecStart too); INVALID for a flag past SPAWN_FLAGS; PERMISSION
//! for a group setpgid would refuse; NOT_FOUND without a loader in the
//! boot image or a session of the loaders. SpawnCommit, body the child's
//! PID u32: the LOADING child of the caller is alive, with the set-ID of
//! its place (SetId) applied and its credentials' generation raised
//! before the reply, and the loader is told through C that the record is
//! ready; reply its status. SpawnAbort, body the child's PID u32: the
//! LOADING child is killed and the SetId of its place wiped; reply its
//! status. NO_PROCESS for a PID of no LOADING child of the caller.
//!
//! ExecStart, through a session (spec 2, 3.2; 5c): body `SpawnStart` with
//! no flags and no group. The service makes a new process for the record,
//! image number one past its own (AGAIN past IMAGE_MAX), with the loader
//! and the record's page, as SpawnStart; the reply waits for Boot: status
//! u32, the record's PID u32 and the copy of C. One exec of a record at a
//! time. ExecCommit, no body, once the loader said "the image is ready":
//! the record moves to the new process in one step (its image number +1,
//! the set-ID of the loader's place, the generation of its credentials
//! raised, its caught signals the default on the page), the loads of
//! children the record started and not committed stop, the service kills
//! the old process and the loader hears that the record is ready. For a
//! record of init's table the loader hears it, and the old process is
//! killed, only once init took the new process for its end line (Replace,
//! below). ExecAbort, no body: the new process is killed and the place
//! goes. The end of the old process before ExecCommit, by itself or by
//! SIGKILL, kills the new one and its quota comes back to the service;
//! the end of the old one after ExecCommit carries the old image number
//! and ends nothing. The identity session carries the image number too:
//! a copy of an old image's identity vouches for nothing.
//!
//! ForkStart, through a session (spec 2, 3.2; 5d): body `ForkStart`. As
//! SpawnStart with no flags and no group: the child's record (LOADING) in
//! the caller's group and session with the caller's six credentials, its
//! process with the caller's quota from the service's pool, the loader at
//! the caller's level; before the record is a target of any signal, its
//! page takes the classes of the caller's actions the body names, so a
//! signal sent to the group while the copy goes on finds what the child
//! will ignore and catch. The reply waits for Boot: status u32, the
//! child's PID u32 and the parent's copy of C, whose loader copies the
//! caller's memory (proto_loader Fork). ForkCommit and ForkAbort, body the
//! child's PID u32: as SpawnCommit and SpawnAbort, for a child of
//! ForkStart alone (NO_PROCESS for any other); SpawnCommit and SpawnAbort
//! take no child of ForkStart.
//!
//! Pool, through a session, no body: status u32 and the bytes u64 of the
//! service's quota left for the children past its reserve, what a probe
//! reads to see that ended loads gave their quota back; then REFUSALS u64,
//! the counts of the starts a child the service refused, by reason
//! (REFUSED_*; the share of a user counts refused execs too), for the probe
//! that tells which limit a refused fork or spawn met.
//!
//! Replace, through the channel with no label, from the service's own
//! thread that tells init of an exec (replace.rs): body the session label
//! u64, at its new image, of the record whose exec init heard of (0 for
//! none yet); the reply waits for an ExecCommit of a record of init's
//! table: status u32, zero u32, that label u64, the ticket init gave the
//! record u64, and one handle, the new process (DUPLICATE, TRANSFER). The
//! thread gives init the process (proto_init REPLACED) and names the label
//! in its next Replace, on which the loader and the old image hear the
//! exec is done.
//!
//! Through the session of a loader (label `Label::loader` on the
//! service's channel, entry 0 of its process): Ready, no body, once the
//! image is loaded and before the loader answers Go: the place may be
//! committed from then on, and SpawnCommit or ExecCommit before it is
//! BAD_STATE, so a parent that commits a load it never let finish holds
//! no place. Boot, no body and two
//! handles, the copies of C for the parent (SEND) and for the service
//! (NOTIFY); reply status u32, the address and the length u64 of the
//! loader's data and stack, which it unmaps at its end, and four handles:
//! the process and the
//! loader's thread (MANAGE, DUPLICATE, TRANSFER), the session of the
//! loaders with the RAM file service (SEND) and the loader's identity
//! (NOTIFY, DUPLICATE, TRANSFER, label `Label::loader` on the identity
//! channel). Take, no body, once the record is ready: reply status u32,
//! the six credentials u32 and the program's session, its identity
//! session and a console (DEBUG) when the service has one; the place of
//! the loader goes with it. BAD_STATE out of that order.
//!
//! SetId, through a notary session whose label has SET_ID (init gives it
//! to the file services of its table): body `SetId`; the place of the
//! loader the ticket names, while it loads (from Boot until Ready) and
//! has no SetId yet, keeps the IDs; PERMISSION otherwise. Vouch of a
//! loader's identity, of the image its place loads, answers with the
//! image and the ticket of its place (`LoaderOf`) only while it loads.
//!
//! Register of a root, through a notary session whose label has the mark of
//! a root (TERMINAL with its notice, PIPE, NET, ENTROPY, DATAFS, PKG or LAYER; init gives each
//! to the one entry of its table that is that service): one handle, a
//! channel of the service with SEND and DUPLICATE (TERMINAL: the notice and
//! that channel). The service keeps it, a later Register of the same mark
//! replacing it (a restarted service registers again), and hands a copy to
//! a loader that asks LoaderRoot with the root's number; the loader sends
//! the root VerifySession. PERMISSION for a session with no such mark.
//!
//! TakeRoot (number 44), through the session of any record: body `LoaderRoot` (the root asked
//! for, here `ROOT_DATA`, `ROOT_LAYER` and `ROOT_GPIO`), no handles. The reply is the status and a copy of the registered
//! root of the data file service with SEND and TRANSFER (the kernel refuses a reply that carries a
//! handle without TRANSFER; there is no DUPLICATE), so that the process can send the root its two
//! requests (SESSION and VERIFY_SESSION) and cannot copy it. The root hands out only sessions whose
//! identity the process service vouches for, so a copy handed on is harmless.
//! UNREGISTERED when the service has sent none, ABSENT when the table of init has no such service at
//! all (the list `roots=` in the own arguments of the process service, built from the table: a
//! client that sees it will never get the root and does not wait), PERMISSION for any other root and
//! for a session that is a loader's or a notary's. The work is one `handle_duplicate`: the process service
//! never calls the data service for it.
//!
//! TtySignal, SetCtty and DropCtty, through a notary session whose label
//! has TERMINAL (init gives it to the terminal service of its table; 5f):
//! the service keeps which session each terminal is the controlling
//! terminal of. SetCtty: body the terminal u32 and the session u32: the
//! terminal becomes the controlling terminal of the session, whose leader
//! lives, when the terminal has no session with a live leader and the
//! session has no terminal; PERMISSION for a session with no live leader,
//! ACCESS for a terminal or a session taken. DropCtty: body the terminal
//! u32: it is no session's. The end of a session's leader takes its
//! terminal from the session. TtySignal: body the terminal u32, the group
//! u32 and the signal u32: the signal goes to every member of the group,
//! with no check of permission (XBD 11.1.9), when the group lies in the
//! session of the terminal; PERMISSION when it does not, NO_PROCESS for a
//! group nobody is in, INVALID for a signal the service does not take
//! (the stop signals until stops come); the reply comes when the request is taken,
//! once the checks pass and the walk has a place among the four the
//! service queues (AGAIN when none is free), and the service walks the
//! group afterwards in the order of the requests, at a level below the
//! terminal service's, so that the wait of the terminal service does not
//! grow with the size of the group.
//!
//! The second half of the page of the generations (from GROUPS_AT) holds a
//! word for each record index: its group in the high half and its session
//! in the low half (`groups_word`), which the service stores with Release
//! when it makes the record, moves it between groups or sessions, and
//! clears when the record is reaped. Vouch's reply names the record index,
//! so a voucher reads the group and session of a client with no call.
//!
//! Through a session: Query has no body or handles. Snapshot reply:
//! status u32, pid u32, parent u32, uid/euid/suid/gid/egid/sgid u32.
//! Change: operation u32, id u32; reply status alone. The kernel answers
//! an accepted request once (spec 6.1): a client sends a Change again only
//! when its send came back INTERRUPTED, which the service never saw, so a
//! Change takes effect once with no journal.
#![cfg_attr(not(test), no_std)]
use abi::ProcessState;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64};
use proto_wire::{Header, Reader, Status, Writer};
pub mod lifetimes;
pub mod retry;
pub mod sporadic;

/// Version 20: `Groups` holds 32 identifiers (SetGroups, GetGroups and the reply to Vouch grow to match).
/// Version 19: the mark LAYER joins the marks of the services that send a root with Register, and
/// TakeRoot gives the root `ROOT_LAYER` of the layer service as it gives `ROOT_DATA`; `ROOTS` is 7.
/// Version 17: the mark PKG joins the marks of the services that send a root with Register, with
/// the root `ROOT_PKG` for the slot Packages of the loader; TakeRoot refuses it.
/// Version 18: bit 62 of the scheduling word of SpawnStart (`START_LOWERED`): the spawn asked
/// for a scheduling below the caller's top.
/// Version 16: TakeRoot (number 44), the process's own request for the root of the data file
/// service, and the mark DATAFS joins the marks of the services that send a root with Register.
/// Version 15: Budget (number 42), the time budgets of POSIX threads under
/// SCHED_SPORADIC (`sporadic`). Version 14: EntropyRejoin (number 4) gives a process that has no channel
/// to init a new session with the entropy service after the service's
/// instance ended. Version 13: LoaderRoot (number 43, which LoaderTerminal
/// had) names the slot whose root it asks for in a body, and the notary marks
/// PIPE, NET and ENTROPY join TERMINAL as the marks of a service that sends
/// its root with Register. Version 21: the deadline of a timer armed with
/// ARMED_REALTIME is calendar time, and CLOCK_STEP (timer operation 8) is
/// gone. Version 22: the CPU set of Create is a last word of 64 bits. Version 23:
/// SystemBudgets (128) reads the time budgets of the services. The mark GPIO and the root
/// `ROOT_GPIO` of the pin service came with no step: `ROOTS` is 8, and no body changed. Version 24:
/// WaitAbandon (129) ends a wait and takes no child.
pub const VERSION: u16 = 24;

/// The bytes of the name a record keeps for `ps` (the last component of
/// the path of its program, cut to fit, with a terminating zero).
pub const NAME_LEN: usize = 16;

mod limits;
mod retained;
pub use limits::{AS, CORE, DATA, FSIZE, MEMLOCK, NOFILE, STACK};
pub use limits::{CORE_UNLIMITED_BYTES, core_bytes};
pub use limits::{ExpenditureRoot, Groups, Limit, ResourceLimits, SUPPLEMENTARY_MAX};
pub use retained::{RetainedLoader, RetainedLoaderReply, RetainedLoaderState};
pub const INVALID: u32 = 500;
pub const PERMISSION: u32 = 501;
pub const FULL: u32 = 502;
pub const UNREGISTERED: u32 = 503;
/// ESRCH: no process of that number.
pub const NO_PROCESS: u32 = 504;
/// ECHILD: no child to wait for.
pub const NO_CHILD: u32 = 505;
/// EAGAIN: a limit of the moment.
pub const AGAIN: u32 = 506;
/// EAGAIN of SpawnStart, ForkStart and ExecStart: no place of the loaders is free for the
/// caller. A place comes back when a load ends, so the client may ask again. A client that
/// does not know the code reads EAGAIN. Added inside the open series 0.12.
pub const AGAIN_PLACE: u32 = 512;
/// EACCES.
pub const ACCESS: u32 = 507;
/// ENOENT: no program of that name.
pub const NOT_FOUND: u32 = 508;
/// A terminal stop was refused for an orphaned group.
pub const ORPHAN: u32 = 509;
/// ShareHeld: the record's generation is not the one asked about; the client
/// the question was for is gone (it asks Vouch again).
pub const STALE: u32 = 510;
/// TakeRoot for a root whose service the table of init does not have: no root will ever come, so
/// the client remembers it and does not wait (UNREGISTERED means "not yet"). Added inside the open
/// series 0.7 with no step of the version.
pub const ABSENT: u32 = 511;

/// The flags of Spawn: those of posix_spawnattr_setflags (Linux values).
pub const SPAWN_SETPGROUP: u32 = 0x02;
pub const SPAWN_SETSID: u32 = 0x80;
pub const SPAWN_RESETIDS: u32 = 0x01;
pub const SPAWN_SETSIGDEF: u32 = 0x04;
pub const SPAWN_SETSIGMASK: u32 = 0x08;
/// The flags SpawnStart takes; the scheduling flags wait for step 5h.
pub const SPAWN_FLAGS: u32 =
    SPAWN_SETPGROUP | SPAWN_SETSID | SPAWN_RESETIDS | SPAWN_SETSIGDEF | SPAWN_SETSIGMASK;

/// Bit 62 of the scheduling word of SpawnStart (bit 63 says the word names a
/// scheduling): the spawn asked for a scheduling below the caller's top, so
/// the child gets the ceiling of its level plus one.
pub const START_LOWERED: u64 = 1 << 62;

/// Where a scheduling word carries the top of the levels of the priorities, in
/// bits 16 to 23 (0 for none).
pub const START_TOP_SHIFT: u32 = 16;

/// Bit 24 of a scheduling word: the top it carries is the child's own
/// (`posix_thread::levels::Child`).
pub const START_OWN_TOP: u64 = 1 << 24;

/// The scheduling word the process service writes for the program of a
/// set-user-ID file, whose caller's word goes with the caller's rights:
/// SCHED_OTHER, with its own top one below `limit`, the limit of the record.
/// The top keeps SCHED_FIFO and SCHED_RR of that program, and of the programs
/// it starts, on the levels they have from any other start.
pub const fn start_word_set_id(limit: u8) -> u64 {
    1 << 63 | (limit.saturating_sub(1) as u64) << START_TOP_SHIFT | START_OWN_TOP
}

/// Records of the service at most: PID = index + RECORDS * generation.
pub const RECORDS: usize = 256;
/// How far below the process service's level its loop works while walks of
/// the terminal are queued (TtySignal). The init table checks that the
/// level so reached lies below the terminal service's.
pub const TTY_STEP_BELOW: u8 = levels::TTY_STEP_BELOW;
/// Generations of a record run from 1 to this. Exhausted indices retire,
/// so a PID stays a positive i32 and an old endpoint never names a new record.
pub const GENERATION_MAX: u32 = (1 << 23) - 1;
/// The level of the thread of the process service that takes a session of the
/// entropy service's root for EntropyRejoin: the entropy service's own, so
/// that the service's step in the loop at its level never waits for the
/// entropy service (the init table checks that the two are equal).
pub const REJOIN_LEVEL: u8 = levels::POSIX_REJOINER.level;
/// The parent PID of a record that init created, and of an orphan: the
/// service itself, the system process that adopts them.
pub const INIT_PID: u32 = 1;
/// The image number of a record's first process; each exec gives the next
/// (5c), up to IMAGE_MAX, past which exec is AGAIN: a number never names
/// two images of one record.
pub const IMAGE: u32 = 1;
pub const IMAGE_MAX: u32 = (1 << 21) - 1;

/// Which place of the service a label names: the record's session, its
/// identity session (bit 62), the place of the notification of its end
/// (bit 61), or, with both bits, the session and the identity of the
/// loader of the record's image (5c).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    Work,
    Identity,
    Exit,
    Loader,
}

/// The label of a place the service gave (spec 2, section 3.1): bit 63
/// set, which no label of init has; bit 62 the identity session, bit 61
/// the exit place, never both; the image number in bits 40-60 (IMAGE); the
/// generation of the record in bits 16-39; its index in bits 0-15.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Label {
    pub index: u16,
    pub generation: u32,
}

impl Label {
    const SERVICE: u64 = 1 << 63;
    const IDENTITY: u64 = 1 << 62;
    const EXIT: u64 = 1 << 61;
    const IMAGE_SHIFT: u32 = 40;
    const IMAGE_MASK: u64 = (1 << 21) - 1;

    /// The label of the record's session of its first image.
    pub const fn raw(self) -> u64 {
        self.raw_at(IMAGE)
    }

    /// The label of the record's session of image `image` (5c: `exec`
    /// gives a record one image after another, IMAGE first).
    pub const fn raw_at(self, image: u32) -> u64 {
        Self::SERVICE
            | (image as u64 & Self::IMAGE_MASK) << Self::IMAGE_SHIFT
            | (self.generation as u64) << 16
            | self.index as u64
    }

    /// The label of the record's exit place of its first image.
    pub const fn exit(self) -> u64 {
        self.exit_at(IMAGE)
    }

    /// The label of the exit place of the process of image `image`.
    pub const fn exit_at(self, image: u32) -> u64 {
        self.raw_at(image) | Self::EXIT
    }

    /// The label of the session and of the identity of the loader of
    /// image `image` of the record.
    pub const fn loader_at(self, image: u32) -> u64 {
        self.raw_at(image) | Self::IDENTITY | Self::EXIT
    }

    /// The label of the identity session of the record's first image.
    pub const fn identity(self) -> u64 {
        self.identity_at(IMAGE)
    }

    /// The label of the identity session of image `image` of the record:
    /// it vouches for the record only while that image is the record's.
    pub const fn identity_at(self, image: u32) -> u64 {
        self.raw_at(image) | Self::IDENTITY
    }

    /// The label of the session and of the identity of the loader of the
    /// record's image: both of bits 62 and 61.
    pub const fn loader(self) -> u64 {
        self.raw() | Self::IDENTITY | Self::EXIT
    }

    /// The record and the place `raw` names, when it is a label the
    /// service gives: bit 63, an image of 1 to IMAGE_MAX, an index below
    /// RECORDS and a generation of 1 to GENERATION_MAX.
    pub const fn parse(raw: u64) -> Option<(Self, Place)> {
        match Self::parse_image(raw) {
            Some((label, place, _)) => Some((label, place)),
            None => None,
        }
    }

    /// `parse` with the image the label names.
    pub const fn parse_image(raw: u64) -> Option<(Self, Place, u32)> {
        let index = (raw & 0xFFFF) as u16;
        let generation = ((raw >> 16) & 0xFF_FFFF) as u32;
        let image = (raw >> Self::IMAGE_SHIFT) & Self::IMAGE_MASK;
        let place = match (raw & Self::IDENTITY != 0, raw & Self::EXIT != 0) {
            (false, false) => Place::Work,
            (true, false) => Place::Identity,
            (false, true) => Place::Exit,
            (true, true) => Place::Loader,
        };
        if raw & Self::SERVICE == 0
            || image == 0
            || index as usize >= RECORDS
            || generation == 0
            || generation > GENERATION_MAX
        {
            return None;
        }
        Some((Self { index, generation }, place, image as u32))
    }

    /// The record whose session has the label `raw`.
    pub const fn from_raw(raw: u64) -> Option<Self> {
        match Self::parse(raw) {
            Some((label, Place::Work)) => Some(label),
            _ => None,
        }
    }

    /// The PID of the record: index + RECORDS * generation.
    pub const fn pid(self) -> u32 {
        self.index as u32 + RECORDS as u32 * self.generation
    }

    /// The next generation, or exhaustion before another endpoint is issued.
    pub const fn next_generation(generation: u32) -> Option<u32> {
        if generation >= GENERATION_MAX {
            None
        } else {
            Some(generation + 1)
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Credentials {
    pub uid: u32,
    pub euid: u32,
    pub suid: u32,
    pub gid: u32,
    pub egid: u32,
    pub sgid: u32,
}
impl Credentials {
    pub const ROOT: Self = Self {
        uid: 0,
        euid: 0,
        suid: 0,
        gid: 0,
        egid: 0,
        sgid: 0,
    };
    /// The credentials of a process init creates without root.
    pub const NOBODY: Self = Self {
        uid: 65534,
        euid: 65534,
        suid: 65534,
        gid: 65534,
        egid: 65534,
        sgid: 65534,
    };
    pub const fn words(self) -> [u32; 6] {
        [
            self.uid, self.euid, self.suid, self.gid, self.egid, self.sgid,
        ]
    }
    pub const fn from_words(w: [u32; 6]) -> Self {
        Self {
            uid: w[0],
            euid: w[1],
            suid: w[2],
            gid: w[3],
            egid: w[4],
            sgid: w[5],
        }
    }
}
/// SERIALS (number 5, one of the gaps below 64; built only with the service feature `trace`): the
/// serials the kernel gave to the processes of the live records, as `proto_wire::serials` has them
/// (triples: the serial, the PID and the name of the record), from the record index in the body,
/// like `List`. It is no enum member: a service without the feature has no code for it. Only a
/// process with the effective user 0 and the record of init's table named `traced` may ask (PERMISSION for any other): the serials show the
/// order in which processes were made.
pub const SERIALS: u16 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Method {
    Create = 1,
    Query = 2,
    Change = 3,
    /// A process that has no channel to init asks for a new session with the
    /// entropy service, which its old one lost when the service's instance
    /// ended. The body is empty and no handles come. Reply: the status u32
    /// and, for status 0, the session (SEND, TRANSFER). PERMISSION: the
    /// process was born under the current instance, or has had its session
    /// in this one. AGAIN: the service has no open root yet or its queue is
    /// full, so the client asks again after a pause. LIMIT_REACHED (the
    /// kernel's status): the service gave `REJOIN_MAX` sessions to this
    /// instance's processes already. The number is one of the four below 64
    /// that were never used: 64 and above name the service's own lines in
    /// the step log.
    EntropyRejoin = 4,
    Loaded = 6,
    Abandon = 7,
    /// A debug session on the program of a PID, for the superuser, in a
    /// service built with the feature `debug` (INVALID in another): the body
    /// is the PID u32, the handles are the channel of the session's notices
    /// (NOTIFY) and the memory object of the copies of pages (MAP_EXEC).
    /// Reply: the status u32, the program's name (`NAME_LEN` bytes) and the
    /// handle of the session. PERMISSION: the caller is not the superuser,
    /// or the program is on the caller's line of parents, in its process
    /// group, or one init started. AGAIN: the program takes a new image.
    /// LIMIT_REACHED (the kernel's status): the caller holds a session
    /// already, or the service its fill.
    Debug = 8,
    /// Empty, about the requester itself, served by a debug image: the next
    /// image of the record stands, stopped by SIGSTOP and reported to its
    /// parent, once its loader has handed it over and before its first
    /// instruction. The mark is taken with that image; ExecAbort clears it,
    /// fork and spawn give it to no child, and an orphaned group is left to
    /// run. A service with no debugger answers INVALID.
    StopAtImage = 9,
    WaitStart = 10,
    WaitTake = 11,
    WaitCancel = 12,
    Kill = 13,
    Router = 14,
    SetPgid = 15,
    SetSid = 16,
    GetPgid = 17,
    GetSid = 18,
    /// Through a notary session: does the process of a record hold the shared
    /// object of a key, and for writing (`ShareHeld`)? Reply: status u32 and
    /// `held` u32 (`HELD_NONE`, `HELD_READ`, `HELD_WRITE`); STALE when the
    /// record's generation is another than the one named.
    ShareHeld = 19,
    Register = 20,
    Vouch = 21,
    SpawnStart = 22,
    Boot = 23,
    Take = 24,
    SpawnCommit = 25,
    SpawnAbort = 26,
    SetId = 27,
    ExecStart = 28,
    ExecCommit = 29,
    ExecAbort = 30,
    Replace = 31,
    Ready = 32,
    Pool = 33,
    ForkStart = 34,
    ForkCommit = 35,
    ForkAbort = 36,
    TtySignal = 37,
    SetCtty = 38,
    DropCtty = 39,
    TtyEvents = 40,
    AckCtty = 41,
    /// Empty handles, through an active loader session before Ready; the
    /// body is `LoaderRoot`. Reply: status and the registered root of the
    /// slot with SEND|TRANSFER (UNREGISTERED when its service sent none).
    LoaderRoot = 43,
    /// Empty body and no handles, through an active loader session before Ready.
    /// Reply: status and the trusted Clock endpoint with SEND|TRANSFER.
    LoaderClock = 45,
    /// The table of images (spec 2, 3.12.2), through the session of a loader
    /// that loads: a body of the operation u32 (`IMAGE_GET`, `IMAGE_PUT`,
    /// `IMAGE_DETACH`), an `ImageKey`, the pages u32 and a path (its length
    /// u32 and its bytes, at most `IMAGE_PATH_MAX`). The path of a Get of a
    /// code part is the one the loader opened for the program, when the
    /// file belongs to UID 0 and has no write bit for the group and the
    /// others; empty for the rest. Put carries the
    /// memory object (MAP_READ, DUPLICATE, TRANSFER, MAP_EXEC for the code,
    /// never MAP_WRITE); a Get that finds the object answers with a copy of
    /// it. The reply to Get: status, the kind u32 (`IMAGE_FOUND` ...) and
    /// the pages u32.
    Image = 46,
    /// setgroups: the body is a `Groups` (the count u32 and 32 IDs u32, the
    /// unused ones 0). PERMISSION unless the caller's effective user ID is
    /// 0, INVALID for a list that is not valid. A change raises the
    /// generation of the credentials. Reply: the status.
    SetGroups = 47,
    /// Generate a directed job signal and return its epoch ticket.
    SignalGeneration = 48,
    /// Apply a delivered default stop with its epoch ticket.
    StopSelf = 49,
    /// Trusted terminal request: detach one PID, including a leader.
    DetachCtty = 50,
    /// Return a claimed process-origin signal; ordinary numbers require ticket 0.
    ReturnSignal = 51,
    /// Exact terminal/SID/link generation, followed by whether CLOCAL is clear.
    DisconnectCtty = 52,
    /// Read the exact retained authority of a previously vouched loader.
    RetainedLoader = 53,
    /// Trusted notary request, empty body/handles; one read-only PID lifetime page.
    RegisterLifetimes = 54,
    GetLimit = 55,
    SetLimit = 56,
    /// The supplementary groups in steps of eight: the body is the first place u32 (0, 8, 16 or 24);
    /// the reply is the status, the count of the list and eight IDs from that place.
    GetGroups = 57,
    /// The root of the data file service for the process (`take_root`): the body is a
    /// `LoaderRoot` and the root can be `ROOT_DATA` alone. The number is the gap at 44.
    TakeRoot = 44,
    /// The timers of the process (`TimerOp`): a body of the operation u32
    /// and its arguments. Numbers 64 and above name the service's own
    /// lines in the step log, so the methods stay below them.
    Timer = 58,
    /// sigqueue: pid u32, signal u32, value u64.
    Queue = 59,
    /// The rendezvous of shared memory: a body of the operation u32 (`SHARE_GET`
    /// ...), the key u64 and the pages u32. Put and Attach carry a memory
    /// object (MAP_READ, MAP_WRITE, DUPLICATE and TRANSFER); a Get that finds
    /// the object answers with a copy of it. The reply to Get: status, the
    /// kind u32 (`SHARED_FOUND` ...) and the pages u32.
    Share = 60,
    /// Through a notary session of a file service (SET_ID): the process
    /// `pid` may map the shared memory of the file `key` (`share_key`), for
    /// writing when `write` is 1, as the image `image` of that process (a
    /// grant of an image that exec replaced is refused). Body pid u32, key
    /// u64, write u32, image u32.
    ShareGrant = 61,
    /// The list of processes (`ps`): a body of the cursor u32, a
    /// record index; the reply is the status u32, the cursor to ask next
    /// u32 (`LIST_END` for no more), and, when the window of at most
    /// `LIST_WINDOW` records from the cursor holds a live one, `1` u32 and
    /// its `Listing`; otherwise `0` u32; then the service's pool, `Pool`
    /// (the quota, what is left of it and the ticks of ended processes, u64 each). Any process may
    /// ask. Times are in counter ticks; `Listing::ticks` and `Pool::retired` say which of them a
    /// caller reads rounded down to a whole hundredth of a second.
    List = 62,
    /// What the process service keeps for the account of the process (F13):
    /// a body of the operation u32 (`account_op`) and its arguments; the
    /// reply is the status u32 and the operation's values.
    Account = 63,
    /// The time budgets of POSIX threads (SCHED_SPORADIC): a body of the
    /// operation u32 (`sporadic::SET` ...) and its fields, each with a `flags`
    /// word and a reserved word that are zero. The number is one of the gaps
    /// below 64. In 0.5.0 the service refuses every operation (`sporadic`).
    Budget = 42,
    /// The time budgets of the system's services, one a request (`/proc/budgets`, #1723): a body
    /// of the cursor u32; the reply is the status u32, the cursor to ask next u32 (`LIST_END` for
    /// no more), and `1` u32 and a `SystemBudget` when the cursor names one, `0` u32 otherwise.
    /// Any process may ask. INVALID: init made no page of the budgets.
    SystemBudgets = 128,
    /// WaitCancel that takes no result, through a session, for a wait whose call will not come
    /// back (a jump out of a handler, the end of the thread): body k u64, reply CANCELLED. A
    /// child whose state was ready stays for the next wait.
    WaitAbandon = 129,
}

/// One time budget as `Method::SystemBudgets` tells it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SystemBudget {
    /// The names of the service and of the budget, zeros after them.
    pub service: [u8; NAME_LEN],
    pub budget: [u8; NAME_LEN],
    pub cpu: u32,
    pub c_us: u32,
    pub t_us: u32,
    pub low: u32,
    /// The overruns counted since the start of the system and whether a long spell of them is
    /// going on; None for a budget whose overruns are not counted.
    pub counted: Option<(u64, bool)>,
}

impl SystemBudget {
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        w.bytes(&self.service)?;
        w.bytes(&self.budget)?;
        for word in [self.cpu, self.c_us, self.t_us, self.low] {
            w.u32(word)?;
        }
        let (total, spell) = self.counted.unwrap_or((0, false));
        w.u32(u32::from(self.counted.is_some()))?;
        w.u32(u32::from(spell))?;
        w.u64(total)
    }

    pub fn read(r: &mut Reader<'_>) -> Result<Self, Status> {
        let service = r.bytes(NAME_LEN)?.try_into().map_err(|_| Status::BadSize)?;
        let budget = r.bytes(NAME_LEN)?.try_into().map_err(|_| Status::BadSize)?;
        let (cpu, c_us, t_us, low) = (r.u32()?, r.u32()?, r.u32()?, r.u32()?);
        let (counted, spell) = (r.u32()? != 0, r.u32()? != 0);
        let total = r.u64()?;
        Ok(Self {
            service,
            budget,
            cpu,
            c_us,
            t_us,
            low,
            counted: counted.then_some((total, spell)),
        })
    }
}

/// The operations of `Method::Account`, the first u32 of its body.
pub mod account_op {
    /// -> the counter ticks the caller's children that were waited for ran,
    /// and theirs, u64, then the part of them spent in the kernel, u64
    /// (getrusage RUSAGE_CHILDREN, times).
    pub const CHILD_TIMES: u32 = 1;
    /// which u32, who u32 (getpriority) -> the least nice value among the
    /// processes selected, i32. ESRCH (`NO_PROCESS`) with none.
    pub const NICE_GET: u32 = 2;
    /// which u32, who u32, nice i32 (setpriority) -> the number of processes
    /// changed u32. `PERMISSION` for a process of another user, `ACCESS` for
    /// a lowered nice without privileges, `NO_PROCESS` with none selected.
    pub const NICE_SET: u32 = 3;
    /// signal u32 -> status. The caller took the occurrence of a signal off
    /// its page while `Page::more` had its bit: the service puts the next
    /// queued one there (or drops the queue of a signal the process ignores).
    pub const SIGNAL_NEXT: u32 = 4;
    /// pid u32 -> the counter ticks the process `pid` has run, u64 (the
    /// CPU-time clock of another process). `NO_PROCESS` for none; PID 1,
    /// init, has no record of its own and answers 0 to a caller of effective
    /// user 0 (`PERMISSION` to another); `PERMISSION` also for a process
    /// the caller could not send a signal to.
    pub const PROCESS_TIME: u32 = 5;
    /// ticks u64, kernel u64 -> status. The child of a fork says how much
    /// its process had run, and how much of it in the kernel, when it bound
    /// its layer: the work of its loader. The service leaves that out of
    /// the account it keeps (the CPU-time clock of the process for its
    /// parent, the children's time after a wait, the process list). Taken
    /// once, and no more than the process has run.
    pub const FORK_BASE: u32 = 6;
}

/// Bit of the signal u32 of `Method::Queue`: the notice of an aio request, whose code is
/// SI_ASYNCIO. To the caller's own process alone.
pub const QUEUE_ASYNCIO: u32 = 0x100;

/// SIGQUEUE_MAX: the occurrences sent by sigqueue that wait for one process
/// at a time (on its page and queued behind), at most.
pub const SIGQUEUE_MAX: usize = 32;

/// PRIO_PROCESS, PRIO_PGRP and PRIO_USER of getpriority and setpriority.
pub const PRIO_PROCESS: u32 = 0;
pub const PRIO_PGRP: u32 = 1;
pub const PRIO_USER: u32 = 2;

/// The key of the shared memory of a file: its device and inode, never 0.
pub const fn share_key(device: u64, inode: u64) -> u64 {
    ((device << 32) | (inode & 0xffff_ffff)) | 1 << 63
}

/// Share: the object of a key, or the right to make it (Get).
pub const SHARE_GET: u32 = 1;
/// Share: the maker of an object hands it over (Put).
pub const SHARE_PUT: u32 = 2;
/// Share: a process that maps an object it has (a forked child) joins its
/// key (Attach).
pub const SHARE_ATTACH: u32 = 3;
/// Share: the caller maps the object no more, or could not make it (Detach).
pub const SHARE_DETACH: u32 = 4;
/// Share: the caller maps an anonymous shared object (MAP_SHARED with no
/// file) and asks for its key; the service makes the key itself and enters the
/// caller as the writer. The body's key and pages are 0. Reply: status u32
/// and the key u64; FULL when the table has no place (the object then has no
/// key and its words wait by polling).
pub const SHARE_ANON: u32 = 5;
/// ShareHeld: the kind of an object that is a file or a segment of one
/// (its key is `share_key`).
pub const HELD_KIND_FILE: u32 = 0;
/// ShareHeld: the kind of an anonymous shared object (its key is the
/// service's).
pub const HELD_KIND_ANON: u32 = 1;
/// ShareHeld reply: the record holds no such object.
pub const HELD_NONE: u32 = 0;
/// ShareHeld reply: the record holds it for reading only.
pub const HELD_READ: u32 = 1;
/// ShareHeld reply: the record holds it for writing.
pub const HELD_WRITE: u32 = 2;
/// Reply to Get: the object comes with the reply.
pub const SHARED_FOUND: u32 = 0;
/// Reply to Get: the caller makes the object and then Puts it.
pub const SHARED_RESERVED: u32 = 1;
/// Reply to Get: the service keeps no more entries; the caller makes an
/// object nobody else will find.
pub const SHARED_FULL: u32 = 2;
/// Reply to Get: another process is making the object; ask again.
pub const SHARED_BUSY: u32 = 3;
/// The entries of the table of images (spec 2, 3.12.2): two for a program
/// (its code and its read-only data).
pub const IMAGES: usize = 32;
/// Image: the object of a key, or the right to make it (Get).
pub const IMAGE_GET: u32 = 1;
/// The longest path an Image request carries (see `Method::Image`).
pub const IMAGE_PATH_MAX: usize = 63;
/// Image: the maker of an object hands it over (Put).
pub const IMAGE_PUT: u32 = 2;
/// Image: the caller made nothing of the entry it reserved (Detach).
pub const IMAGE_DETACH: u32 = 3;
/// Reply to Get: the object comes with the reply.
pub const IMAGE_FOUND: u32 = 0;
/// Reply to Get: the caller makes the object and then Puts it.
pub const IMAGE_RESERVED: u32 = 1;
/// Reply to Get: the table has no place; the caller makes an object that
/// is not registered.
pub const IMAGE_FULL: u32 = 2;
/// The parts of a program's image that processes share.
pub const IMAGE_CODE: u32 = 0;
pub const IMAGE_RODATA: u32 = 1;

/// What names an image part in the table: the part and the identity of the
/// file the loader's image session shows (spec 2, 3.12.2). The table
/// compares all of it, with no hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageKey {
    pub part: u32,
    pub device: u64,
    pub inode: u64,
    pub size: u64,
    pub modify: (i64, u32),
    pub change: (i64, u32),
}

impl ImageKey {
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        w.u32(self.part)?;
        w.u64(self.device)?;
        w.u64(self.inode)?;
        w.u64(self.size)?;
        w.u64(self.modify.0 as u64)?;
        w.u32(self.modify.1)?;
        w.u64(self.change.0 as u64)?;
        w.u32(self.change.1)
    }

    pub fn read(r: &mut Reader<'_>) -> Result<ImageKey, Status> {
        let part = r.u32()?;
        let device = r.u64()?;
        let inode = r.u64()?;
        let size = r.u64()?;
        let modify = (r.u64()? as i64, r.u32()?);
        let change = (r.u64()? as i64, r.u32()?);
        if part > IMAGE_RODATA || modify.1 > 999_999_999 || change.1 > 999_999_999 {
            return Err(Status::BadSize);
        }
        Ok(ImageKey {
            part,
            device,
            inode,
            size,
            modify,
            change,
        })
    }
}

impl Method {
    pub const fn header(self) -> Header {
        Header {
            version: VERSION,
            method: self as u16,
        }
    }
}
/// Method numbers of the probe images only (features `tty-probe`,
/// `image-probe`, `lifetime-probe` of the service and the probes that ask
/// them) start here; no production method may reach it (`METHODS` is checked
/// below), so a new production method cannot collide with a probe's.
pub const PROBE_BASE: u16 = 0xfff0;
/// The terminal probe's methods through a notary session: a newborn target and
/// the groups of a session.
pub const PROBE_NEWBORN: u16 = 0xfff1;
pub const PROBE_GROUPS: u16 = 0xfff2;
/// The signal probe's method: a copy of a child's session (feature `return-probe`).
pub const PROBE_CHILD_SESSION: u16 = 0xfff3;
const _: () = assert!(PROBE_NEWBORN >= PROBE_BASE && PROBE_GROUPS >= PROBE_BASE);
const _: () = assert!(PROBE_CHILD_SESSION >= PROBE_BASE);
const _: () = {
    let mut i = 0;
    while i < METHODS.len() {
        assert!(METHODS[i] < PROBE_BASE);
        i += 1;
    }
};

// SERIALS has no member of `Method`, so its number is held free of the members here.
const _: () = {
    let mut i = 0;
    while i < METHODS.len() {
        assert!(METHODS[i] != SERIALS);
        i += 1;
    }
};

/// The numbers kept free for the methods of later releases: below 64 the table is full. A method
/// takes the first of them and moves the start. The service refuses a number of the block with
/// UNKNOWN_METHOD, as every number that `METHODS` does not hold. The step log of the service
/// counts them together (rt::service, `NOTICE`).
pub const FREE_METHODS: core::ops::Range<u16> = 130..192;
const _: () = assert!(FREE_METHODS.end <= PROBE_BASE);
const _: () = {
    let mut i = 0;
    while i < METHODS.len() {
        assert!(METHODS[i] < FREE_METHODS.start || METHODS[i] >= FREE_METHODS.end);
        i += 1;
    }
};

pub const METHODS: &[u16] = &[
    1, 2, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
    28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51,
    52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 128, 129,
];

/// The mark of a notary session's label: bit 62 with bit 63 clear, which
/// no record's label has; only init makes such labels on the service's
/// channel (proto_init CONNECT of a voucher).
pub const NOTARY: u64 = 1 << 62;

/// Whether `label` is that of a notary session.
pub const fn is_notary(label: u64) -> bool {
    label & (1 << 63) == 0 && label & NOTARY != 0
}

/// The mark of the notary session of a service that may say a file is
/// set-ID (SetId): bit 61 with NOTARY, which init gives only to the file
/// services its table names.
pub const SET_ID: u64 = 1 << 61;

/// The mark of the notary session of the terminal service: bit 60 with
/// NOTARY, which init gives only to the terminal services its table names
/// (TtySignal, SetCtty, DropCtty).
pub const TERMINAL: u64 = 1 << 60;

/// Whether `label` is that of the terminal service's notary session.
pub const fn is_terminal(label: u64) -> bool {
    is_notary(label) && label & TERMINAL != 0
}

/// The marks of the notary sessions of the services that send their root
/// to the process service with Register, which init gives only to the
/// entry of its table that is such a service: the channel service (PIPE),
/// the network service (NET) and the entropy service (ENTROPY). Bits 59 to
/// 57, with NOTARY; TERMINAL is the fourth.
pub const PIPE: u64 = 1 << 59;
pub const NET: u64 = 1 << 58;
pub const ENTROPY: u64 = 1 << 57;
/// The mark of the notary session of the data file service: bit 56, with NOTARY, which init gives
/// only to the entry of its table that is that service.
pub const DATAFS: u64 = 1 << 56;
/// The mark of the notary session of the package service: bit 55, with NOTARY, which init gives
/// only to the entry of its table that is that service.
pub const PKG: u64 = 1 << 55;
/// The mark of the notary session of the layer service: bit 54, with NOTARY, which init gives only
/// to the entry of its table that is that service.
pub const LAYER: u64 = 1 << 54;
/// The mark of the pin service (services/gpio), which init gives to the entry of its table that is
/// that service.
pub const GPIO: u64 = 1 << 53;

/// The roots the process service keeps for the loaders, by the slot they
/// are the root of: a loader asks for one with LoaderRoot and sends it
/// VerifySession.
pub const ROOT_TERMINAL: u32 = 0;
pub const ROOT_PIPES: u32 = 1;
pub const ROOT_NET: u32 = 2;
pub const ROOT_ENTROPY: u32 = 3;
pub const ROOT_DATA: u32 = 4;
pub const ROOT_PKG: u32 = 5;
pub const ROOT_LAYER: u32 = 6;
pub const ROOT_GPIO: u32 = 7;
pub const ROOTS: usize = 8;

/// The marks of the roots, in the order of the roots.
pub const ROOT_MARKS: [u64; ROOTS] = [TERMINAL, PIPE, NET, ENTROPY, DATAFS, PKG, LAYER, GPIO];

/// The root a notary label may register: the one whose mark it has, and
/// none for a label with no mark or with two (init gives one at most).
pub const fn root_of(label: u64) -> Option<u32> {
    if !is_notary(label) {
        return None;
    }
    let mut found = None;
    let mut i = 0;
    while i < ROOTS {
        if label & ROOT_MARKS[i] != 0 {
            if found.is_some() {
                return None;
            }
            found = Some(i as u32);
        }
        i += 1;
    }
    found
}

/// The request of TakeRoot for `root` (`ROOT_DATA`, `ROOT_LAYER` and `ROOT_GPIO` are
/// given): the header of method 44 and
/// the body of LoaderRoot. The layer builds it with this, and the service's handler reads it with
/// `LoaderRoot::read` after the header.
pub fn take_root(root: u32, w: &mut Writer) -> Result<(), Status> {
    Method::TakeRoot.header().write(w)?;
    LoaderRoot { root }.write(w)
}

/// The body of LoaderRoot: the root asked for (`ROOT_TERMINAL` and the
/// others).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoaderRoot {
    pub root: u32,
}

impl LoaderRoot {
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        w.u32(self.root)
    }

    /// BAD_SIZE out of the layout or for a root the service has no place for.
    pub fn read(mut r: Reader<'_>) -> Result<Self, Status> {
        let root = r.u32()?;
        r.finish()?;
        if root as usize >= ROOTS {
            return Err(Status::BadSize);
        }
        Ok(Self { root })
    }
}

/// The terminals of the terminal service: the console, 8 pseudo-terminals
/// and the one of the screen's shell.
pub const TERMINALS: usize = 10;
/// Pending departures per terminal, including the active link's reserve.
pub const CTTY_EVENTS: usize = 8;

/// The offset of the group and session words in the page of the
/// generations.
pub const GROUPS_AT: usize = RECORDS * 8;

/// The word of a record's group `pgid` and session `sid`.
pub const fn groups_word(pgid: u32, sid: u32) -> u64 {
    (pgid as u64) << 32 | sid as u64
}

/// The group and session of a word of the second half of the page; None
/// for a cleared word.
pub const fn groups_of(word: u64) -> Option<(u32, u32)> {
    if word == 0 {
        None
    } else {
        Some(((word >> 32) as u32, word as u32))
    }
}

/// Whether `label` is that of a notary session that may send SetId.
pub const fn may_set_id(label: u64) -> bool {
    is_notary(label) && label & SET_ID != 0
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Change {
    Uid = 1,
    EffectiveUid = 2,
    Gid = 3,
    EffectiveGid = 4,
}
impl Change {
    pub const fn from_number(n: u32) -> Option<Self> {
        match n {
            1 => Some(Self::Uid),
            2 => Some(Self::EffectiveUid),
            3 => Some(Self::Gid),
            4 => Some(Self::EffectiveGid),
            _ => None,
        }
    }
}

/// The body of Create: the process as init's table has it (proto_init
/// ADOPT), its quota in bytes, room for handles, ceiling and the priority
/// of its first thread, root credentials when `root`, and the ticket init
/// gave the record (proto_init Adoption), which Replace names the record's
/// new process by after an exec; 0 for a process init knows nothing of.
///
/// | Bytes | Field |
/// |---|---|
/// | 0..8 | quota |
/// | 8..12 | handle limit |
/// | 12 | ceiling |
/// | 13 | priority |
/// | 14 | root: 0 or 1 |
/// | 15 | 0 |
/// | 16..24 | ticket |
/// | 24..40 | name |
/// | 40..48 | the level `free` |
/// | 48..56 | CPU set |
///
/// The CPU mask is the CPUs the process's threads run on (kernel spec 8,
/// `process_create` x8): the service passes it on to its children, fork,
/// spawn and exec alike. 0 gives the process the service's own mask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Create {
    pub quota: u64,
    pub handle_limit: u32,
    pub ceiling: u8,
    pub priority: u8,
    pub root: bool,
    pub cpus: u64,
    pub ticket: u64,
    /// The name the record shows (`name_of` of its program), zeros for
    /// none.
    pub name: [u8; NAME_LEN],
    /// The level a thread with no budget works at most (the record's `free`,
    /// process_create x2), 0 for the ceiling.
    pub free: u8,
}

impl Create {
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        w.u64(self.quota)?;
        w.u32(self.handle_limit)?;
        w.bytes(&[self.ceiling, self.priority, u8::from(self.root), 0])?;
        w.u64(self.ticket)?;
        w.bytes(&self.name)?;
        w.u64(u64::from(self.free))?;
        w.u64(self.cpus)
    }

    /// BAD_SIZE out of the layout; a ceiling or priority past 63, a
    /// priority above the ceiling, a root byte past 1 or a byte 15 that is not
    /// zero too.
    pub fn read(mut r: Reader<'_>) -> Result<Self, Status> {
        let quota = r.u64()?;
        let handle_limit = r.u32()?;
        let b = r.bytes(4)?;
        let ticket = r.u64()?;
        let mut name = [0; NAME_LEN];
        name.copy_from_slice(r.bytes(NAME_LEN)?);
        let free = r.u64()?;
        let cpus = r.u64()?;
        r.finish()?;
        let (ceiling, priority) = (b[0], b[1]);
        if ceiling > 63
            || priority == 0
            || priority > ceiling
            || b[2] > 1
            || b[3] != 0
            || free > ceiling.into()
        {
            return Err(Status::BadSize);
        }
        Ok(Self {
            quota,
            handle_limit,
            ceiling,
            priority,
            root: b[2] == 1,
            cpus,
            ticket,
            name,
            free: free as u8,
        })
    }
}

/// The bytes of the page of the credentials generations: a u64 for each
/// record index (see Register).
pub const GENERATIONS_SIZE: usize = RECORDS * 8;
/// A retired record has this mark until its index starts a later generation.
pub const GENERATION_DEAD: u64 = 1 << 63;
/// The final generation remains terminal, including after retirement or reuse.
/// Ordinary reuse clears death; invalidation can retain a retired death mark.
pub const fn next_generation(old: u64, retain_dead: bool) -> u64 {
    let generation = old & !GENERATION_DEAD;
    if generation == GENERATION_DEAD - 1 {
        return u64::MAX;
    }
    (generation + 1)
        | if retain_dead {
            old & GENERATION_DEAD
        } else {
            0
        }
}

/// Reserve live generations before a mutation or a multi-stage handoff.
pub const fn generation_room(old: u64, steps: u64) -> bool {
    let used = old & !GENERATION_DEAD;
    steps != 0 && steps <= !GENERATION_DEAD && used <= !GENERATION_DEAD - steps
}

/// The words of the reply to Vouch (`WhoReply`): the fields before the groups, the groups, six
/// limits of four words and the root of two.
const WHO_LIMITS: usize = 21 + SUPPLEMENTARY_MAX;
const WHO_WORDS: usize = WHO_LIMITS + 4 * limits::LIMITS + 2;
pub const WHO_LEN: usize = 4 * WHO_WORDS;

/// The reply to Vouch: status u32 (0), the record's PID u32, the six
/// credentials u32, the generation of the credentials u64, then 1 u32
/// for the identity of a loader (0 for a process's), the image u32 and the
/// ticket of the loader's place u64 (zeros for a process), the record's
/// index u32 and the ceiling u32 (1 to 63: the highest level the record's
/// process may have, which the services that order waiters cut a client's
/// claim to), then the terminal u32 and its generation u64
/// (u32::MAX and 0 for no attachment), current image, groups, finite limits and expenditure root: `WHO_LEN` bytes (316 with 32 supplementary groups).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WhoReply {
    pub pid: u32,
    pub credentials: Credentials,
    pub generation: u64,
    pub loader: Option<LoaderOf>,
    pub index: u32,
    /// The ceiling of the record's process (1 to 63).
    pub ceiling: u8,
    /// Controlling terminal attachment; invalidated by its exact departure.
    pub ctty: Option<(u32, u64)>,
    pub image: u32,
    pub groups: Groups,
    pub limits: ResourceLimits,
    pub root: ExpenditureRoot,
}

/// What Vouch says of a loader's identity: the image of the record it
/// loads, and the ticket of its place, which SetId names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoaderOf {
    pub image: u32,
    pub ticket: u64,
}

/// A service-owned snapshot encoded directly from its immutable record fields.
pub struct Vouch<'a> {
    pub pid: u32,
    pub credentials: Credentials,
    pub generation: u64,
    pub loader: Option<LoaderOf>,
    pub index: u32,
    pub ceiling: u8,
    pub ctty: Option<(u32, u64)>,
    pub image: u32,
    pub groups: &'a Groups,
    pub limits: &'a ResourceLimits,
    pub root: ExpenditureRoot,
}
impl Vouch<'_> {
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        let mut words = [0u32; 19];
        words[1] = self.pid;
        words[2..8].copy_from_slice(&self.credentials.words());
        let pair = |v: u64| [v as u32, (v >> 32) as u32];
        words[8..10].copy_from_slice(&pair(self.generation));
        let (mark, image, ticket) = self.loader.map_or((0, 0, 0), |l| (1, l.image, l.ticket));
        words[10] = mark;
        words[11] = image;
        words[12..14].copy_from_slice(&pair(ticket));
        words[14] = self.index;
        words[15] = u32::from(self.ceiling);
        let (terminal, generation) = self.ctty.unwrap_or((u32::MAX, 0));
        words[16] = terminal;
        words[17..19].copy_from_slice(&pair(generation));
        for word in &mut words {
            *word = word.to_le();
        }
        // SAFETY: the initialized u32 array has no padding; every word is little endian.
        w.bytes(unsafe {
            core::slice::from_raw_parts(words.as_ptr().cast::<u8>(), words.len() * 4)
        })?;
        w.u32(self.image)?;
        self.groups.write(w)?;
        self.limits.write(w)?;
        w.u32(self.root.pid)?;
        w.u32(self.root.generation)
    }
}
impl WhoReply {
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        Vouch {
            pid: self.pid,
            credentials: self.credentials,
            generation: self.generation,
            loader: self.loader,
            index: self.index,
            ceiling: self.ceiling,
            ctty: self.ctty,
            image: self.image,
            groups: &self.groups,
            limits: &self.limits,
            root: self.root,
        }
        .write(w)
    }

    /// BAD_SIZE out of the layout, for a PID of 0 or past the signed range,
    /// or a credential of -1.
    pub fn read(bytes: &[u8]) -> Result<Self, Status> {
        if bytes.len() != WHO_LEN {
            return Err(Status::BadSize);
        }
        let mut wire = core::mem::MaybeUninit::<[u32; WHO_WORDS]>::uninit();
        // SAFETY: exactly WHO_LEN source bytes initialize the aligned array's words.
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                wire.as_mut_ptr().cast::<u8>(),
                bytes.len(),
            )
        };
        // SAFETY: the exact whole array was initialized by the copy above.
        let mut wire = unsafe { wire.assume_init() };
        for word in &mut wire {
            *word = u32::from_le(*word);
        }
        if wire[0] != 0 {
            return Err(Status::BadSize);
        }
        let wide = |at: usize| u64::from(wire[at]) | (u64::from(wire[at + 1]) << 32);
        let pid = wire[1];
        let mut words = [0; 6];
        words.copy_from_slice(&wire[2..8]);
        let generation = wide(8);
        let (mark, loader_image, ticket) = (wire[10], wire[11], wide(12));
        let (index, ceiling) = (wire[14], wire[15]);
        let (terminal, ctty_generation) = (wire[16], wide(17));
        let ctty = match (terminal, ctty_generation) {
            (u32::MAX, 0) => None,
            (t, g) if (t as usize) < TERMINALS && g != 0 => Some((t, g)),
            _ => return Err(Status::BadSize),
        };
        let image = wire[19];
        let groups = Groups {
            count: wire[20],
            ids: wire[21..WHO_LIMITS]
                .try_into()
                .map_err(|_| Status::BadSize)?,
        };
        if !groups.valid() {
            return Err(Status::BadSize);
        }
        let limits = ResourceLimits {
            values: core::array::from_fn(|i| Limit {
                soft: wide(WHO_LIMITS + 4 * i),
                hard: wide(WHO_LIMITS + 2 + 4 * i),
            }),
        };
        if !limits.valid() {
            return Err(Status::BadSize);
        }
        let root = ExpenditureRoot {
            pid: wire[WHO_WORDS - 2],
            generation: wire[WHO_WORDS - 1],
        };
        if generation == 0
            || generation & GENERATION_DEAD != 0
            || image == 0
            || root.pid == 0
            || root.generation == 0
        {
            return Err(Status::BadSize);
        }
        if pid == 0
            || pid > i32::MAX as u32
            || words.contains(&u32::MAX)
            || index as usize >= RECORDS
            || ceiling == 0
            || ceiling > 63
        {
            return Err(Status::BadSize);
        }
        let loader = match (mark, loader_image, ticket) {
            (0, 0, 0) => None,
            (1, loader_image, ticket) if loader_image == image && ticket != 0 => Some(LoaderOf {
                image: loader_image,
                ticket,
            }),
            _ => return Err(Status::BadSize),
        };
        Ok(Self {
            pid,
            credentials: Credentials::from_words(words),
            generation,
            loader,
            index,
            ceiling: ceiling as u8,
            ctty,
            image,
            groups,
            limits,
            root,
        })
    }
}

/// The options of WaitStart, with Linux's values: WNOHANG, WSTOPPED (or
/// WUNTRACED), WEXITED, WCONTINUED and WNOWAIT. Waitpid sends WEXITED.
pub const WNOHANG: u32 = 1;
pub const WSTOPPED: u32 = 2;
pub const WEXITED: u32 = 4;
pub const WCONTINUED: u32 = 8;
pub const WNOWAIT: u32 = 0x0100_0000;
pub const WAIT_OPTIONS: u32 = WNOHANG | WSTOPPED | WEXITED | WCONTINUED | WNOWAIT;

/// The children a wait takes: the child of a PID, any child, or the
/// children of a process group (waitpid's pid > 0, -1, < -1; 0 is the
/// caller's own group).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selector {
    Pid(u32),
    Any,
    Group(u32),
}

impl Selector {
    /// The selector of waitpid's `pid`, with the caller's group `own`.
    pub const fn of(pid: i32, own: u32) -> Self {
        match pid {
            -1 => Selector::Any,
            0 => Selector::Group(own),
            p if p > 0 => Selector::Pid(p as u32),
            p => Selector::Group(p.unsigned_abs()),
        }
    }
}

/// The body of WaitStart: waitpid's pid (the caller's group already put
/// for 0) and the options.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitStart {
    pub selector: Selector,
    pub options: u32,
}

impl WaitStart {
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        let (kind, id) = match self.selector {
            Selector::Pid(pid) => (1, pid),
            Selector::Any => (0, 0),
            Selector::Group(pgid) => (2, pgid),
        };
        w.u32(kind)?;
        w.u32(id)?;
        w.u32(self.options)
    }

    /// BAD_SIZE out of the layout, for an unknown kind, an id of 0 or an
    /// option past WAIT_OPTIONS.
    pub fn read(mut r: Reader<'_>) -> Result<Self, Status> {
        let (kind, id, options) = (r.u32()?, r.u32()?, r.u32()?);
        r.finish()?;
        let selector = match (kind, id) {
            (0, 0) => Selector::Any,
            (1, pid) if pid != 0 => Selector::Pid(pid),
            (2, pgid) if pgid != 0 => Selector::Group(pgid),
            _ => return Err(Status::BadSize),
        };
        if options & !WAIT_OPTIONS != 0 {
            return Err(Status::BadSize);
        }
        Ok(Self { selector, options })
    }
}

/// What a wait found: the latest child exit, stop or continuation, none
/// yet (WNOHANG), or no child of the selector at all (ECHILD).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitResult {
    Ended { pid: u32, end: End, uid: u32 },
    Stopped { pid: u32, signal: u8, uid: u32 },
    Continued { pid: u32, uid: u32 },
    Nothing,
    NoChild,
}

impl WaitResult {
    /// pid u32, kind u32 (1 exited, 2 signaled, 6 signaled with a core, 0 nothing, 3 no child),
    /// value u32 (the code or the signal), uid u32: 16 bytes.
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        let (pid, kind, value, uid) = match *self {
            WaitResult::Ended {
                pid,
                end: End::Exited(code),
                uid,
            } => (pid, 1, code, uid),
            WaitResult::Ended {
                pid,
                end: End::Signaled(n),
                uid,
            } => (pid, 2, n, uid),
            WaitResult::Ended {
                pid,
                end: End::Dumped(n),
                uid,
            } => (pid, 6, n, uid),
            WaitResult::Stopped { pid, signal, uid } => (pid, 4, signal, uid),
            WaitResult::Continued { pid, uid } => (pid, 5, SIGCONT, uid),
            WaitResult::Nothing => (0, 0, 0, 0),
            WaitResult::NoChild => (0, 3, 0, 0),
        };
        w.u32(pid)?;
        w.u32(kind)?;
        w.u32(value.into())?;
        w.u32(uid)
    }

    pub fn read(bytes: &[u8]) -> Result<Self, Status> {
        let mut r = Reader::new(bytes);
        let (pid, kind, value, uid) = (r.u32()?, r.u32()?, r.u32()?, r.u32()?);
        r.finish()?;
        let value = u8::try_from(value).map_err(|_| Status::BadSize)?;
        match (kind, pid) {
            (1, p) if p != 0 => Ok(WaitResult::Ended {
                pid,
                end: End::Exited(value),
                uid,
            }),
            (2, p) if p != 0 => Ok(WaitResult::Ended {
                pid,
                end: End::Signaled(value),
                uid,
            }),
            (6, p) if p != 0 => Ok(WaitResult::Ended {
                pid,
                end: End::Dumped(value),
                uid,
            }),
            (4, p) if p != 0 && matches!(value, SIGSTOP | SIGTSTP | SIGTTIN | SIGTTOU) => {
                Ok(WaitResult::Stopped {
                    pid,
                    signal: value,
                    uid,
                })
            }
            (5, p) if p != 0 && value == SIGCONT => Ok(WaitResult::Continued { pid, uid }),
            (0, 0) => Ok(WaitResult::Nothing),
            (3, 0) => Ok(WaitResult::NoChild),
            _ => Err(Status::BadSize),
        }
    }
}

/// Where the page of its record lies in a POSIX process.
pub mod job;

pub const PAGE_ADDRESS: usize = 0x0D00_0000;
/// The version of the page's layout.
pub const PAGE_VERSION: u32 = 3;

/// The page of a record (spec 2, 3.1, 3.3), one page in the process at
/// PAGE_ADDRESS and in the service. The service writes the identity and
/// the signals that wait for the process with their information; the
/// process writes which signals it ignores and catches, and the flags of
/// SIGCHLD, which the service reads as hints and checks.
#[repr(C)]
pub struct Page {
    pub version: AtomicU32,
    pub pid: AtomicU32,
    pub ppid: AtomicU32,
    pub pgid: AtomicU32,
    pub sid: AtomicU32,
    _zero: u32,
    /// The signals sent to the process that no thread took yet, bit n - 1
    /// for signal n.
    pub pending: AtomicU64,
    /// The process's: the signals whose action ignores them, those it
    /// catches, and PAGE_NOCLDWAIT, PAGE_NOCLDSTOP, PAGE_CHLD_IGNORED.
    pub ignored: AtomicU64,
    pub caught: AtomicU64,
    pub flags: AtomicU64,
    /// The signal mask of the main thread at the process's start: that of
    /// the thread whose posix_spawn made it ([P24-SPAWN]); the service
    /// writes it, and `ignored` too, before the process runs.
    pub start_mask: AtomicU64,
    /// The scheduling of the main thread at the process's start: bit 63
    /// when set, the policy in bits 0 to 7 and the priority in bits 8 to
    /// 15 (POSIX_SPAWN_SETSCHEDULER and SETSCHEDPARAM, or the inheritance
    /// of the caller's); the service writes it with `start_mask`.
    pub start_sched: AtomicU64,
    /// The CPUs the process may place its threads on, bit n for CPU n
    /// (sched_setaffinity); 0 for all of them. A child takes its parent's
    /// and an exec keeps it, and the service puts the main thread of a new
    /// image on one of these.
    pub cpus: AtomicU64,
    /// The places of the process's live threads, bit n for the thread of
    /// place n (the layer's table of threads; the main thread is place 0):
    /// the layer sets and clears the bits, and `/proc/<pid>/task` lists
    /// them. 0 for a process whose layer has not set it yet.
    pub threads: AtomicU64,
    /// Epoch and pending bits for maskable job stops and SIGCONT.
    pub stop_word: AtomicU64,
    pub cont_word: AtomicU64,
    /// The signals that have more occurrences queued in the service behind
    /// the one on the page (bit n - 1 for signal n): a thread that takes
    /// one asks the service for the next (`account_op::SIGNAL_NEXT`).
    pub more: AtomicU64,
    /// The information of the first sending of each pending signal.
    pub info: [PageInfo; 64],
}

/// The operations of `Method::Timer`, the first u32 of its body. The times
/// are nanoseconds on the scale of the kernel's `clock_now`; a reply of a
/// setting is the status, then the time left u64 and the interval u64.
pub mod timer_op {
    /// signal u32 (0: none), value u64 -> id u32.
    pub const CREATE: u32 = 1;
    /// id u32, armed u32, deadline u64, interval u64 -> the setting before.
    pub const SET: u32 = 2;
    /// id u32 -> the setting.
    pub const GET: u32 = 3;
    /// id u32.
    pub const DELETE: u32 = 4;
    /// id u32 -> the overrun count u32.
    pub const OVERRUN: u32 = 5;
    /// armed u32, deadline u64, interval u64 -> the setting before: the
    /// alarm of the process (it survives exec).
    pub const ALARM_SET: u32 = 6;
    /// -> the setting of the alarm.
    pub const ALARM_GET: u32 = 7;
    /// id u32, count u64: the helper of the library tells that the timer
    /// `id`, a place made with `CREATE_EXTERNAL`, expired `count` times
    /// (the expiries it missed plus one). The service sends the signal as
    /// for a timer it keeps: code SI_TIMER, merged with one that waits, the
    /// overrun count of `OVERRUN`.
    pub const FIRE: u32 = 9;
    /// Bit 9 of the signal u32 of CREATE: the timer is on the processor
    /// time of the process and the library keeps its deadline; the place
    /// counts in the timers of the process.
    pub const CREATE_EXTERNAL: u32 = 0x200;
    /// Bit of `armed` in SET: the deadline is an absolute time of
    /// CLOCK_REALTIME, in nanoseconds since 1970; the timer is due when the
    /// calendar reaches it, and its interval counts on the calendar.
    pub const ARMED_REALTIME: u32 = 2;
}

/// SA_NOCLDWAIT on SIGCHLD.
pub const PAGE_NOCLDWAIT: u64 = 1;
/// SA_NOCLDSTOP on SIGCHLD.
pub const PAGE_NOCLDSTOP: u64 = 2;
/// SIGCHLD set to SIG_IGN, which reaps children at once.
pub const PAGE_CHLD_IGNORED: u64 = 4;

/// The information of a signal sent to a process (siginfo_t): its code,
/// the sender's PID and real UID, for SIGCHLD the child's status, and for
/// sigqueue and a timer (SI_QUEUE, SI_TIMER) the value (the bytes of the
/// C union sigval).
#[repr(C)]
pub struct PageInfo {
    pub code: AtomicI32,
    pub pid: AtomicU32,
    pub uid: AtomicU32,
    pub status: AtomicI32,
    pub value: AtomicU64,
}

const _: () = assert!(core::mem::size_of::<Page>() <= 4096);

/// si_code of a signal kill sent, and of SIGCHLD.
pub const SI_USER: i32 = 0;
/// The code of a signal `pthread_kill` sent to a thread: Linux's SI_TKILL
/// (SI_TKILL of relibc's signal.h on stafeto). `raise` and `abort` say SI_USER.
pub const SI_TKILL: i32 = -6;
/// The code of a signal sigqueue sent (SI_QUEUE of relibc's signal.h).
pub const SI_QUEUE: i32 = -1;
/// The code of a signal a timer sent (SI_TIMER of relibc's signal.h on
/// stafeto: Linux's -2, apart from the codes of SIGCHLD).
pub const SI_TIMER: i32 = -2;
/// The code of the notice of an aio request (SI_ASYNCIO of relibc's signal.h). It is queued,
/// counted and carried as a signal of sigqueue is.
pub const SI_ASYNCIO: i32 = -4;

/// Whether a signal of `code` was queued by `Method::Queue`.
pub const fn by_queue(code: i32) -> bool {
    code == SI_QUEUE || code == SI_ASYNCIO
}

/// Whether the information of a signal of `code` carries a value.
pub const fn carries_value(code: i32) -> bool {
    by_queue(code) || code == SI_TIMER
}
/// The code of a signal of the terminal (INTR, QUIT, SUSP): Linux's SI_KERNEL.
pub const SI_KERNEL: i32 = 0x80;
pub const CLD_EXITED: i32 = 1;
pub const CLD_KILLED: i32 = 2;
pub const CLD_DUMPED: i32 = 3;
pub const CLD_STOPPED: i32 = 5;
pub const CLD_CONTINUED: i32 = 6;

/// The body of SpawnStart: the spawn-flags u32 (SPAWN_FLAGS), the
/// process group u32, the caller's level u32, at which the loader runs,
/// the signal mask u64 the child's main thread starts with (the caller's,
/// or that of POSIX_SPAWN_SETSIGMASK) and the signals u64 whose action
/// POSIX_SPAWN_SETSIGDEF sets to the default (bit n - 1 for signal n), and
/// the scheduling word u64 of the child's main thread (`Page::start_sched`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpawnStart {
    pub flags: u32,
    pub pgroup: u32,
    pub level: u8,
    pub mask: u64,
    pub default: u64,
    pub sched: u64,
    /// The name the record shows: the last component of the program's
    /// path, with a terminating zero; all zeros keeps the parent's.
    pub name: [u8; NAME_LEN],
}

impl SpawnStart {
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        w.u32(self.flags)?;
        w.u32(self.pgroup)?;
        w.u32(self.level.into())?;
        w.u64(self.mask)?;
        w.u64(self.default)?;
        w.u64(self.sched)?;
        w.bytes(&self.name)
    }

    /// BAD_SIZE out of the layout or with a level past 63.
    pub fn read(mut r: Reader<'_>) -> Result<Self, Status> {
        let (flags, pgroup, level) = (r.u32()?, r.u32()?, r.u32()?);
        let (mask, default, sched) = (r.u64()?, r.u64()?, r.u64()?);
        let mut name = [0; NAME_LEN];
        name.copy_from_slice(r.bytes(NAME_LEN)?);
        r.finish()?;
        let level = u8::try_from(level)
            .ok()
            .filter(|&l| l <= 63)
            .ok_or(Status::BadSize)?;
        Ok(Self {
            flags,
            pgroup,
            level,
            mask,
            default,
            sched,
            name,
        })
    }
}

/// What a signal from the superuser to PID 1 asks of init, as the `init` of BusyBox takes
/// them and its applets `halt`, `poweroff` and `reboot` send them: SIGUSR1 and SIGUSR2 stop
/// the system, SIGTERM restarts it. The value is SHUTDOWN's `kind`
/// (`proto_init::SHUTDOWN_OFF`, `SHUTDOWN_RESET`); None for any other signal.
pub const fn stop_of_signal(signal: u8) -> Option<u32> {
    match signal {
        SIGUSR1 | SIGUSR2 => Some(0),
        SIGTERM => Some(1),
        _ => None,
    }
}

/// The name of a record from the path of its program: the last
/// component, at most `NAME_LEN - 1` bytes, then zeros.
pub fn name_of(path: &[u8]) -> [u8; NAME_LEN] {
    let end = path.iter().rposition(|&b| b != b'/').map_or(0, |i| i + 1);
    let path = &path[..end];
    let start = path.iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1);
    let base = &path[start..];
    let mut name = [0; NAME_LEN];
    let n = base.len().min(NAME_LEN - 1);
    name[..n].copy_from_slice(&base[..n]);
    name
}

/// The records a List request looks at.
pub const LIST_WINDOW: u32 = 64;
/// The cursor of a List reply that has no more records.
pub const LIST_END: u32 = u32::MAX;

/// What a List reply tells of a live record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listing {
    pub pid: u32,
    pub parent: u32,
    pub pgid: u32,
    pub sid: u32,
    pub uid: u32,
    pub euid: u32,
    pub gid: u32,
    pub egid: u32,
    /// 0 running, 1 stopped, 2 a zombie, 3 asleep (its main thread waits for
    /// a message or a reply, or is parked).
    pub state: u32,
    /// The terminal plus one (0 for none): the console is 1.
    pub tty: u32,
    /// The CPU the process's main thread runs on.
    pub cpu: u32,
    /// The CPUs the process may use: the mask of its page (`Page::cpus`)
    /// within the CPUs of its record, 0 for all.
    pub cpus: u64,
    /// The process's nice value, -20 to 19 (setpriority), which its
    /// children inherit.
    pub nice: i32,
    /// The time the process has run, the images before an exec included, in
    /// counter ticks, always; for a process the caller may not signal,
    /// rounded down to a whole hundredth of a second.
    pub ticks: u64,
    /// The bytes of memory charged to the process now (its quota's `used`).
    pub memory: u64,
    /// The places of its live threads (`Page::threads`).
    pub threads: u64,
    pub name: [u8; NAME_LEN],
}

/// The reasons a start of a child is refused, the indices of the counts
/// that follow the pool in the reply of Pool.
pub const REFUSED_CHILDREN: usize = 0;
pub const REFUSED_LOADERS: usize = 1;
pub const REFUSED_LABEL: usize = 2;
pub const REFUSED_GENERATIONS: usize = 3;
pub const REFUSED_POOL: usize = 4;
pub const REFUSED_CREATE: usize = 5;
pub const REFUSED_PIECE: usize = 6;
/// The share of a user other than 0 (#719): its records, its places of the loaders, and the
/// room in the pool it leaves for user 0. The last two count refused execs too.
pub const REFUSED_USER: usize = 7;
pub const REFUSED_USER_LOADERS: usize = 8;
pub const REFUSED_USER_POOL: usize = 9;
/// The number of reasons.
pub const REFUSALS: usize = 10;

/// The memory the process service has to give to processes: its quota, and
/// the part of it that no process holds. The tail of a List reply.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pool {
    pub total: u64,
    pub free: u64,
    /// The time the processes that ended ran, theirs alone: what the time of
    /// the live processes lacks of the time all have run. In counter ticks,
    /// always; for a caller other than the superuser, rounded down to a
    /// whole hundredth of a second.
    pub retired: u64,
}

impl Pool {
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        w.u64(self.total)?;
        w.u64(self.free)?;
        w.u64(self.retired)
    }

    pub fn read(r: &mut Reader<'_>) -> Result<Self, Status> {
        Ok(Self {
            total: r.u64()?,
            free: r.u64()?,
            retired: r.u64()?,
        })
    }
}

impl Listing {
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        for word in [
            self.pid,
            self.parent,
            self.pgid,
            self.sid,
            self.uid,
            self.euid,
            self.gid,
            self.egid,
            self.state,
            self.tty,
            self.cpu,
        ] {
            w.u32(word)?;
        }
        w.u32(self.nice as u32)?;
        w.u64(self.ticks)?;
        w.u64(self.memory)?;
        w.u64(self.cpus)?;
        w.u64(self.threads)?;
        w.bytes(&self.name)
    }

    pub fn read(r: &mut Reader<'_>) -> Result<Self, Status> {
        let mut words = [0; 11];
        for word in &mut words {
            *word = r.u32()?;
        }
        let nice = r.u32()? as i32;
        let ticks = r.u64()?;
        let memory = r.u64()?;
        let cpus = r.u64()?;
        let threads = r.u64()?;
        let mut name = [0; NAME_LEN];
        name.copy_from_slice(r.bytes(NAME_LEN)?);
        Ok(Self {
            pid: words[0],
            parent: words[1],
            pgid: words[2],
            sid: words[3],
            uid: words[4],
            euid: words[5],
            gid: words[6],
            egid: words[7],
            state: words[8],
            tty: words[9],
            cpu: words[10],
            cpus,
            nice,
            ticks,
            memory,
            threads,
            name,
        })
    }
}

/// The body of ForkStart: the caller's level u32, at which the loader
/// runs, then the words of the page (`Page`) the child starts with: the
/// signals its actions ignore u64 and catch u64, and its flags of SIGCHLD
/// u64 (PAGE_NOCLDWAIT, PAGE_NOCLDSTOP, PAGE_CHLD_IGNORED).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForkStart {
    pub level: u8,
    pub ignored: u64,
    pub caught: u64,
    pub flags: u64,
}

/// The flags of the page ForkStart takes.
pub const PAGE_FLAGS: u64 = PAGE_NOCLDWAIT | PAGE_NOCLDSTOP | PAGE_CHLD_IGNORED;

impl ForkStart {
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        w.u32(self.level.into())?;
        w.u64(self.ignored)?;
        w.u64(self.caught)?;
        w.u64(self.flags)
    }

    /// BAD_SIZE out of the layout, with a level past 63 or a flag past
    /// PAGE_FLAGS.
    pub fn read(mut r: Reader<'_>) -> Result<Self, Status> {
        let level = r.u32()?;
        let (ignored, caught, flags) = (r.u64()?, r.u64()?, r.u64()?);
        r.finish()?;
        let level = u8::try_from(level)
            .ok()
            .filter(|&l| l <= 63)
            .ok_or(Status::BadSize)?;
        if flags & !PAGE_FLAGS != 0 {
            return Err(Status::BadSize);
        }
        Ok(Self {
            level,
            ignored,
            caught,
            flags,
        })
    }
}

/// The body of SetId: the ticket of the loader's place u64 (Vouch's
/// `LoaderOf`), the record's PID u32 and image u32, the user ID u32 and
/// the group ID u32 the file sets (NO_ID for none).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetId {
    pub ticket: u64,
    pub pid: u32,
    pub image: u32,
    pub uid: u32,
    pub gid: u32,
}

/// An ID SetId leaves as it is.
pub const NO_ID: u32 = u32::MAX;

impl SetId {
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        w.u64(self.ticket)?;
        w.u32(self.pid)?;
        w.u32(self.image)?;
        w.u32(self.uid)?;
        w.u32(self.gid)
    }

    /// BAD_SIZE out of the layout or with neither ID.
    pub fn read(mut r: Reader<'_>) -> Result<Self, Status> {
        let ticket = r.u64()?;
        let (pid, image, uid, gid) = (r.u32()?, r.u32()?, r.u32()?, r.u32()?);
        r.finish()?;
        if uid == NO_ID && gid == NO_ID {
            return Err(Status::BadSize);
        }
        Ok(Self {
            ticket,
            pid,
            image,
            uid,
            gid,
        })
    }
}

/// The body of ShareHeld: the record's index u32 and generation u64 (what
/// Vouch said), the kind u32 (`HELD_KIND_FILE`, `HELD_KIND_ANON`) and the
/// key u64.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShareHeld {
    pub index: u32,
    pub generation: u64,
    pub kind: u32,
    pub key: u64,
}

impl ShareHeld {
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        w.u32(self.index)?;
        w.u64(self.generation)?;
        w.u32(self.kind)?;
        w.u64(self.key)
    }

    /// BAD_SIZE out of the layout, for an index past the table, a kind
    /// other than the two or a key of 0.
    pub fn read(mut r: Reader<'_>) -> Result<Self, Status> {
        let index = r.u32()?;
        let generation = r.u64()?;
        let (kind, key) = (r.u32()?, r.u64()?);
        r.finish()?;
        if index as usize >= RECORDS || kind > HELD_KIND_ANON || key == 0 {
            return Err(Status::BadSize);
        }
        Ok(Self {
            index,
            generation,
            kind,
            key,
        })
    }
}

/// What the reply to ShareHeld says: the right the record has to the object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Held {
    None,
    Read,
    Write,
}

impl Held {
    pub const fn word(self) -> u32 {
        match self {
            Held::None => HELD_NONE,
            Held::Read => HELD_READ,
            Held::Write => HELD_WRITE,
        }
    }

    /// The reply bytes (the status u32 and the right u32): 8 bytes, a held
    /// past 2 is BAD_SIZE; a refusal is the status alone (4 bytes), which
    /// comes back as that status (STALE for another generation).
    pub fn read(bytes: &[u8]) -> Result<Self, Status> {
        let mut r = Reader::new(bytes);
        let status = r.u32()?;
        if status != 0 {
            r.finish()?;
            return Err(Status::from_code(status));
        }
        let held = r.u32()?;
        r.finish()?;
        match held {
            HELD_NONE => Ok(Held::None),
            HELD_READ => Ok(Held::Read),
            HELD_WRITE => Ok(Held::Write),
            _ => Err(Status::BadSize),
        }
    }
}

/// How a process ended, as wait reports it (spec 2, section 3.1): the
/// kernel's reason read with PROCESS_STATE. The layer's `_exit(s)` exits
/// with `s & 0xFF`, its death by signal `n` with `0x100 | n`, and `0x80` in it
/// when it tried to write a core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// WIFEXITED, the low 8 bits of the status.
    Exited(u8),
    /// WIFSIGNALED with the signal's number.
    Signaled(u8),
    /// The same, and the process tried to write a core (WCOREDUMP).
    Dumped(u8),
}

pub const SIGHUP: u8 = 1;
pub const SIGILL: u8 = 4;
pub const SIGTRAP: u8 = 5;
pub const SIGBUS: u8 = 7;
pub const SIGFPE: u8 = 8;
pub const SIGKILL: u8 = 9;
pub const SIGUSR1: u8 = 10;
pub const SIGUSR2: u8 = 12;
pub const SIGALRM: u8 = 14;
pub const SIGSEGV: u8 = 11;
pub const SIGTERM: u8 = 15;
pub const SIGCHLD: u8 = 17;
pub const SIGCONT: u8 = 18;
pub const SIGSTOP: u8 = 19;
pub const SIGTSTP: u8 = 20;
pub const SIGTTIN: u8 = 21;
pub const SIGTTOU: u8 = 22;
/// The highest signal number (Linux AArch64, relibc's NSIG - 1).
pub const SIGNAL_MAX: u8 = 64;

impl End {
    /// The end that `state` reports; None for a process alive. A kill is
    /// SIGKILL; a fault the signal of its class of exception (ESR EC):
    /// SIGSEGV for an abort of an instruction or data (EC 0x20, 0x21, 0x24,
    /// 0x25) but an alignment fault, SIGBUS for that and a misaligned PC
    /// or SP (EC 0x22, 0x26), SIGFPE for a floating-point trap (EC 0x2C),
    /// SIGTRAP for BRK (EC 0x3C), SIGILL for the others (EC 0x00, 0x0E).
    /// A state this abi does not know counts as a kill.
    pub const fn of(state: ProcessState) -> Option<End> {
        match state {
            ProcessState::Alive => None,
            ProcessState::Exited { code } => Some(Self::exited(code)),
            ProcessState::Killed | ProcessState::Unknown(_) => Some(End::Signaled(SIGKILL)),
            ProcessState::Fault { esr, .. } => Some(End::Signaled(fault_signal(esr))),
        }
    }

    /// The end of a process_exit with `code`.
    pub const fn exited(code: u64) -> End {
        let n = (code & 0xFF) as u8;
        let signal = n & 0x7F;
        if code >> 8 == 1 && signal >= 1 && signal <= SIGNAL_MAX {
            if n & 0x80 != 0 {
                End::Dumped(signal)
            } else {
                End::Signaled(signal)
            }
        } else {
            End::Exited(n)
        }
    }

    /// The status wait stores (Linux's layout): the code in bits 8-15 for
    /// an exit, the signal in bits 0-6 for a death by signal.
    pub const fn wait_status(self) -> i32 {
        match self {
            End::Exited(code) => (code as i32) << 8,
            End::Signaled(n) => n as i32,
            End::Dumped(n) => n as i32 | 0x80,
        }
    }
}

/// The signal of a fault whose ESR is `esr` (End::of).
pub const fn fault_signal(esr: u64) -> u8 {
    const ALIGNMENT: u64 = 0b10_0001;
    let class = (esr >> 26) & 0x3F;
    let status = esr & 0x3F;
    match class {
        0x20 | 0x21 | 0x24 | 0x25 if status == ALIGNMENT => SIGBUS,
        0x20 | 0x21 | 0x24 | 0x25 => SIGSEGV,
        0x22 | 0x26 => SIGBUS,
        0x2C => SIGFPE,
        0x3C => SIGTRAP,
        _ => SIGILL,
    }
}

/// The name of signal `n` of Linux AArch64, as init prints an end.
pub const fn signal_name(n: u8) -> &'static str {
    const NAMES: [&str; 32] = [
        "SIG0",
        "SIGHUP",
        "SIGINT",
        "SIGQUIT",
        "SIGILL",
        "SIGTRAP",
        "SIGABRT",
        "SIGBUS",
        "SIGFPE",
        "SIGKILL",
        "SIGUSR1",
        "SIGSEGV",
        "SIGUSR2",
        "SIGPIPE",
        "SIGALRM",
        "SIGTERM",
        "SIGSTKFLT",
        "SIGCHLD",
        "SIGCONT",
        "SIGSTOP",
        "SIGTSTP",
        "SIGTTIN",
        "SIGTTOU",
        "SIGURG",
        "SIGXCPU",
        "SIGXFSZ",
        "SIGVTALRM",
        "SIGPROF",
        "SIGWINCH",
        "SIGIO",
        "SIGPWR",
        "SIGSYS",
    ];
    if (n as usize) < NAMES.len() {
        NAMES[n as usize]
    } else {
        "SIGRT"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn the_three_signals_of_busybox_stop_the_system_and_no_other_does() {
        for signal in 0..=64 {
            let expected = match signal {
                SIGUSR1 | SIGUSR2 => Some(0),
                SIGTERM => Some(1),
                _ => None,
            };
            assert_eq!(stop_of_signal(signal), expected, "{signal}");
        }
    }
    #[test]
    fn exhausted_generation_never_reopens_an_old_authority() {
        assert_eq!(next_generation(0, false), 1);
        assert_eq!(next_generation(GENERATION_DEAD | 7, false), 8);
        assert_eq!(
            next_generation(GENERATION_DEAD | 7, true),
            GENERATION_DEAD | 8
        );
        let last = GENERATION_DEAD - 1;
        let exhausted = next_generation(last, false);
        assert_eq!(exhausted, u64::MAX);
        for retain in [false, true] {
            assert_eq!(next_generation(last, retain), exhausted);
            assert_eq!(next_generation(exhausted, retain), exhausted);
        }
        assert!(!generation_room(last, 1));
        assert!(generation_room(last - 1, 1));
        assert!(!generation_room(last - 1, 2));
        assert!(generation_room(last - 2, 2));
        assert!(!generation_room(last - 2, 3));
        assert!(generation_room(last - 3, 3));
        assert!(generation_room(GENERATION_DEAD | 7, 4));
        assert!(!generation_room(exhausted, 1));
        assert!(!generation_room(0, 0));
    }

    #[test]
    fn protocol_fields_and_numbers_are_stable() {
        let value = Credentials::from_words([1, 2, 3, 4, 5, 6]);
        assert_eq!(value.words(), [1, 2, 3, 4, 5, 6]);
        assert_eq!(Credentials::ROOT.words(), [0; 6]);
        let methods = [
            Method::Create,
            Method::Query,
            Method::Change,
            Method::EntropyRejoin,
            Method::Loaded,
            Method::Abandon,
            Method::Debug,
            Method::StopAtImage,
            Method::WaitStart,
            Method::WaitTake,
            Method::WaitCancel,
            Method::Kill,
            Method::Router,
            Method::SetPgid,
            Method::SetSid,
            Method::GetPgid,
            Method::GetSid,
            Method::ShareHeld,
            Method::Register,
            Method::Vouch,
            Method::SpawnStart,
            Method::Boot,
            Method::Take,
            Method::SpawnCommit,
            Method::SpawnAbort,
            Method::SetId,
            Method::ExecStart,
            Method::ExecCommit,
            Method::ExecAbort,
            Method::Replace,
            Method::Ready,
            Method::Pool,
            Method::ForkStart,
            Method::ForkCommit,
            Method::ForkAbort,
            Method::TtySignal,
            Method::SetCtty,
            Method::DropCtty,
            Method::TtyEvents,
            Method::AckCtty,
            Method::Budget,
            Method::LoaderRoot,
            Method::TakeRoot,
            Method::LoaderClock,
            Method::Image,
            Method::SetGroups,
            Method::SignalGeneration,
            Method::StopSelf,
            Method::DetachCtty,
            Method::ReturnSignal,
            Method::DisconnectCtty,
            Method::RetainedLoader,
            Method::RegisterLifetimes,
            Method::GetLimit,
            Method::SetLimit,
            Method::GetGroups,
            Method::Timer,
            Method::Queue,
            Method::Share,
            Method::ShareGrant,
            Method::List,
            Method::Account,
            Method::SystemBudgets,
            Method::WaitAbandon,
        ];
        assert_eq!(methods.len(), METHODS.len());
        for (i, m) in methods.iter().enumerate() {
            assert_eq!(*m as u16, METHODS[i]);
            assert_eq!(m.header().version, VERSION);
        }
        for i in 1..=4 {
            assert_eq!(Change::from_number(i).unwrap() as u32, i);
        }
        assert_eq!(Change::from_number(0), None);
        assert_eq!(Change::from_number(5), None);
        assert_eq!(Credentials::NOBODY.words(), [65534; 6]);
    }

    #[test]
    fn a_system_budget_comes_back_as_it_went() {
        let mut row = SystemBudget {
            cpu: 1,
            c_us: 1_000,
            t_us: 10_000,
            low: 3,
            counted: Some((1 << 40, true)),
            ..SystemBudget::default()
        };
        row.service[..4].copy_from_slice(b"uart");
        row.budget[..3].copy_from_slice(b"irq");
        for row in [
            row,
            SystemBudget {
                counted: None,
                ..row
            },
        ] {
            let mut w = Writer::new();
            row.write(&mut w).unwrap();
            let mut r = Reader::new(w.as_bytes());
            assert_eq!(SystemBudget::read(&mut r), Ok(row));
            assert_eq!(r.finish(), Ok(()));
        }
    }

    #[test]
    fn the_free_block_holds_no_method_and_is_as_long_as_it_says() {
        assert_eq!(FREE_METHODS, 130..192);
        for number in FREE_METHODS {
            assert!(!METHODS.contains(&number) && number != SERIALS);
        }
    }

    #[test]
    fn entropy_rejoin_has_its_own_number_below_the_step_log() {
        // The number is one of the gaps of the table, and below 64, where the
        // lines of the step log of the service start (rt::service).
        assert_eq!(Method::EntropyRejoin as u16, 4);
        assert!(METHODS.contains(&4));
        assert_eq!(METHODS.iter().filter(|&&m| m == 4).count(), 1);
        assert!(
            METHODS
                .iter()
                .all(|&m| m < 64 || m >= Method::SystemBudgets as u16)
        );
        // The request is a header and no body.
        let header = Method::EntropyRejoin.header();
        assert_eq!(header.version, VERSION);
        assert_eq!(header.bytes().len(), 8);
        assert_eq!(Header::read(&mut Reader::new(&header.bytes())), Ok(header));
    }

    #[test]
    fn an_image_key_roundtrips_and_refuses_bad_fields() {
        let key = ImageKey {
            part: IMAGE_RODATA,
            device: 1 << 40,
            inode: 7,
            size: 3 << 20,
            modify: (-5, 999_999_999),
            change: (9, 1),
        };
        let mut w = Writer::new();
        key.write(&mut w).unwrap();
        assert_eq!(w.as_bytes().len(), 52);
        assert_eq!(ImageKey::read(&mut Reader::new(w.as_bytes())), Ok(key));
        for end in 0..w.as_bytes().len() {
            assert!(ImageKey::read(&mut Reader::new(&w.as_bytes()[..end])).is_err());
        }
        for bad in [
            ImageKey { part: 2, ..key },
            ImageKey {
                change: (0, 1_000_000_000),
                ..key
            },
        ] {
            let mut w = Writer::new();
            bad.write(&mut w).unwrap();
            assert!(ImageKey::read(&mut Reader::new(w.as_bytes())).is_err());
        }
    }

    #[test]
    fn labels_are_the_services_own_and_name_one_place() {
        let label = Label {
            index: 5,
            generation: 3,
        };
        assert_eq!(label.raw(), 1 << 63 | 1 << 40 | 3 << 16 | 5);
        assert_eq!(Label::from_raw(label.raw()), Some(label));
        assert_eq!(Label::parse(label.exit()), Some((label, Place::Exit)));
        assert_eq!(
            Label::parse(label.identity()),
            Some((label, Place::Identity))
        );
        assert_eq!(Label::from_raw(label.exit()), None, "no session's label");
        assert_eq!(Label::parse(label.loader()), Some((label, Place::Loader)));
        assert_eq!(Label::from_raw(label.loader()), None, "no record's session");
        assert_eq!(label.pid(), 5 + 256 * 3);
        // Labels of init, both place bits, other image numbers, an index
        // past the records and generation 0 name no record.
        for raw in [
            0,
            7,
            3 << 16 | 5,
            label.loader() & !(1 << 63),
            label.raw() & !(1 << 40),
            1 << 63 | 1 << 40 | 3 << 16 | 256,
            1 << 63 | 1 << 40 | 5,
            1 << 63 | 1 << 40 | u64::from(GENERATION_MAX + 1) << 16,
        ] {
            assert_eq!(Label::parse(raw), None, "{raw:#x}");
        }
        let last = Label {
            index: 255,
            generation: GENERATION_MAX,
        };
        assert_eq!(Label::from_raw(last.raw()), Some(last));
        assert!(i32::try_from(last.pid()).is_ok());
        assert_eq!(Label::next_generation(GENERATION_MAX), None);
        assert_eq!(
            Label::next_generation(GENERATION_MAX - 1),
            Some(GENERATION_MAX)
        );
        assert_eq!(Label::next_generation(1), Some(2));
    }

    #[test]
    fn create_round_trips_and_refuses_bad_levels() {
        let create = Create {
            quota: 512 * 4096,
            handle_limit: 32,
            ceiling: 31,
            priority: 30,
            root: true,
            cpus: 1 << 63 | 0b0011,
            ticket: 0x1234,
            name: name_of(b"/bin/busybox-probe"),
            free: 30,
        };
        let mut w = Writer::new();
        create.write(&mut w).unwrap();
        assert_eq!(w.as_bytes().len(), 56);
        assert_eq!(Create::read(Reader::new(w.as_bytes())), Ok(create));
        let mut above = w.as_bytes().to_vec();
        above[40] = 32;
        assert_eq!(Create::read(Reader::new(&above)), Err(Status::BadSize));
        let mut byte = w.as_bytes().to_vec();
        byte[15] = 3;
        assert_eq!(Create::read(Reader::new(&byte)), Err(Status::BadSize));
        for (ceiling, priority, root) in [(64, 30, 0), (31, 32, 0), (31, 0, 0), (31, 30, 2)] {
            let mut w = Writer::new();
            w.u64(4096).unwrap();
            w.u32(16).unwrap();
            w.bytes(&[ceiling, priority, root, 0]).unwrap();
            w.u64(0).unwrap();
            w.bytes(&[0; NAME_LEN]).unwrap();
            w.u64(0).unwrap();
            w.u64(0).unwrap();
            assert_eq!(
                Create::read(Reader::new(w.as_bytes())),
                Err(Status::BadSize),
                "{ceiling} {priority} {root}"
            );
        }
    }

    #[test]
    fn who_round_trips_and_refuses_what_is_no_identity() {
        let reply = WhoReply {
            pid: 300,
            credentials: Credentials::NOBODY,
            generation: 1 << 40 | 7,
            loader: None,
            index: 44,
            ceiling: 31,
            ctty: Some((0, 5)),
            image: 1,
            groups: Groups::EMPTY,
            limits: ResourceLimits::initial(2 * 1024 * 1024),
            root: ExpenditureRoot {
                pid: 2,
                generation: 1,
            },
        };
        let mut w = Writer::new();
        reply.write(&mut w).unwrap();
        assert_eq!(w.as_bytes().len(), WHO_LEN);
        assert_eq!(WHO_LEN, 316);
        assert_eq!(WhoReply::read(w.as_bytes()), Ok(reply));
        for resource in [CORE, FSIZE, NOFILE] {
            let mut infinite = reply;
            infinite.limits.values[resource] = Limit {
                soft: u64::MAX,
                hard: u64::MAX,
            };
            let mut encoded = Writer::new();
            infinite.write(&mut encoded).unwrap();
            assert_eq!(WhoReply::read(encoded.as_bytes()), Ok(infinite));
        }
        for resource in [DATA, STACK, AS] {
            let mut bad = w.as_bytes().to_vec();
            let start = (WHO_LIMITS + 2 + 4 * resource) * 4;
            bad[start..start + 8].fill(0xff);
            assert_eq!(WhoReply::read(&bad), Err(Status::BadSize));
        }
        let mut bytes = w.as_bytes().to_vec();
        bytes[4..8].fill(0);
        assert_eq!(WhoReply::read(&bytes), Err(Status::BadSize), "pid 0");
        assert_eq!(WhoReply::read(&w.as_bytes()[..63]), Err(Status::BadSize));
        bytes = w.as_bytes().to_vec();
        bytes[56..60].copy_from_slice(&(RECORDS as u32).to_le_bytes());
        assert_eq!(WhoReply::read(&bytes), Err(Status::BadSize), "index");
        let loader = WhoReply {
            loader: Some(LoaderOf {
                image: 1,
                ticket: 3 << 8 | 5,
            }),
            ..reply
        };
        let mut w = Writer::new();
        loader.write(&mut w).unwrap();
        assert_eq!(WhoReply::read(w.as_bytes()), Ok(loader));
        let mut bytes = w.as_bytes().to_vec();
        bytes[40] = 2;
        assert_eq!(WhoReply::read(&bytes), Err(Status::BadSize), "mark 2");
        // The ceiling is the word after the index, 1 to 63.
        assert_eq!(&w.as_bytes()[56..64], &[44, 0, 0, 0, 31, 0, 0, 0][..]);
        for bad in [0u32, 64, u32::MAX] {
            let mut bytes = w.as_bytes().to_vec();
            bytes[60..64].copy_from_slice(&bad.to_le_bytes());
            assert_eq!(
                WhoReply::read(&bytes),
                Err(Status::BadSize),
                "ceiling {bad}"
            );
        }
        for ceiling in [1u8, 63] {
            let mut again = WhoReply { ceiling, ..loader };
            let mut w = Writer::new();
            again.write(&mut w).unwrap();
            assert_eq!(WhoReply::read(w.as_bytes()).unwrap().ceiling, ceiling);
            again.ceiling = 0;
            let mut w = Writer::new();
            again.write(&mut w).unwrap();
            assert_eq!(WhoReply::read(w.as_bytes()), Err(Status::BadSize));
        }
        assert_eq!(GENERATIONS_SIZE, 2048);
        assert_eq!(GROUPS_AT + RECORDS * 8, 4096, "both halves in a page");
        assert_eq!(groups_of(groups_word(300, 257)), Some((300, 257)));
        assert_eq!(groups_of(0), None);
        assert!(is_terminal(NOTARY | TERMINAL));
        assert!(!is_terminal(NOTARY));
        assert!(!is_terminal(1 << 63 | NOTARY | TERMINAL));
    }

    #[test]
    fn a_root_is_registered_by_its_own_mark_alone() {
        // The marks are distinct bits below SET_ID and above init's counter.
        let mut all = 0;
        for mark in ROOT_MARKS {
            assert_eq!(mark.count_ones(), 1);
            assert_eq!(all & mark, 0);
            assert!(mark < SET_ID && mark > 1 << 40);
            all |= mark;
        }
        for (i, mark) in ROOT_MARKS.into_iter().enumerate() {
            assert_eq!(root_of(NOTARY | mark | 7), Some(i as u32));
            // A session of a service with no mark, or with the mark of no
            // notary session, has no root to register.
            assert_eq!(root_of(mark | 7), None);
            assert_eq!(root_of(1 << 63 | NOTARY | mark), None);
        }
        assert_eq!(root_of(NOTARY | 7), None);
        assert_eq!(root_of(NOTARY | SET_ID | 7), None);
        assert_eq!(root_of(NOTARY | PIPE | NET), None);
    }

    /// The request the layer sends is the one the service's handler reads: the header names method
    /// 44 at this version, and the body after it is a LoaderRoot of the root asked for. (The planted
    /// fault: a body written with the root's index shifted, or another method number, fails here.)
    #[test]
    fn the_take_root_request_of_the_layer_is_the_one_the_service_reads() {
        let mut w = Writer::new();
        take_root(ROOT_DATA, &mut w).unwrap();
        let bytes = w.as_bytes();
        let mut r = Reader::new(bytes);
        let header = proto_wire::Header::read(&mut r).unwrap();
        assert_eq!(
            (header.method, header.version),
            (Method::TakeRoot as u16, VERSION)
        );
        assert_eq!(header.method, 44);
        assert_eq!(
            LoaderRoot::read(Reader::new(&bytes[proto_wire::HEADER_LEN..])),
            Ok(LoaderRoot { root: ROOT_DATA })
        );
    }

    #[test]
    fn loader_root_has_one_layout() {
        let mut w = Writer::new();
        LoaderRoot { root: ROOT_PIPES }.write(&mut w).unwrap();
        assert_eq!(
            LoaderRoot::read(Reader::new(w.as_bytes())),
            Ok(LoaderRoot { root: ROOT_PIPES })
        );
        let mut w = Writer::new();
        LoaderRoot { root: ROOTS as u32 }.write(&mut w).unwrap();
        assert_eq!(
            LoaderRoot::read(Reader::new(w.as_bytes())),
            Err(Status::BadSize)
        );
        assert_eq!(LoaderRoot::read(Reader::new(&[])), Err(Status::BadSize));
        assert_eq!(Method::LoaderRoot as u16, 43);
    }

    /// The data file service has the fifth root and a mark of its own, and TakeRoot has the number
    /// of the gap at 44, below the step log, in the list of the methods.
    #[test]
    fn the_data_service_has_its_root_and_take_root_its_number() {
        assert_eq!(
            (ROOT_DATA, ROOT_PKG, ROOT_LAYER, ROOT_GPIO, ROOTS),
            (4, 5, 6, 7, 8)
        );
        assert_eq!(root_of(NOTARY | GPIO | 3), Some(ROOT_GPIO));
        assert_eq!(LAYER, 1 << 54);
        assert_eq!(ROOT_MARKS[ROOT_LAYER as usize], LAYER);
        assert_eq!(root_of(NOTARY | LAYER | 3), Some(ROOT_LAYER));
        assert_eq!(root_of(NOTARY | LAYER | PKG), None);
        assert_eq!(DATAFS, 1 << 56);
        assert_eq!(PKG, 1 << 55);
        assert_eq!(ROOT_MARKS[ROOT_PKG as usize], PKG);
        assert_eq!(root_of(NOTARY | PKG | 3), Some(ROOT_PKG));
        assert_eq!(root_of(NOTARY | PKG | DATAFS), None);
        assert_eq!(ROOT_MARKS[ROOT_DATA as usize], DATAFS);
        assert_eq!(root_of(NOTARY | DATAFS | 3), Some(ROOT_DATA));
        assert_eq!(root_of(NOTARY | DATAFS | PIPE), None);
        assert_eq!(Method::TakeRoot as u16, 44);
        assert!(METHODS.contains(&44));
        assert!(
            METHODS
                .iter()
                .all(|&m| m < 64 || m >= Method::SystemBudgets as u16)
        );
        assert_eq!(VERSION, 24);
        let mut w = Writer::new();
        LoaderRoot { root: ROOT_DATA }.write(&mut w).unwrap();
        assert_eq!(
            LoaderRoot::read(Reader::new(w.as_bytes())),
            Ok(LoaderRoot { root: ROOT_DATA })
        );
    }

    #[test]
    fn share_held_has_one_layout() {
        let ask = ShareHeld {
            index: 12,
            generation: 1 << 40 | 3,
            kind: HELD_KIND_ANON,
            key: 0x0000_0007_0000_0001,
        };
        let mut w = Writer::new();
        ask.write(&mut w).unwrap();
        assert_eq!(w.as_bytes().len(), 24);
        assert_eq!(ShareHeld::read(Reader::new(w.as_bytes())), Ok(ask));
        for cut in [0, 4, 23] {
            assert_eq!(
                ShareHeld::read(Reader::new(&w.as_bytes()[..cut])),
                Err(Status::BadSize),
                "cut {cut}"
            );
        }
        let mut long = w.as_bytes().to_vec();
        long.push(0);
        assert_eq!(ShareHeld::read(Reader::new(&long)), Err(Status::BadSize));
        let bad = |ask: ShareHeld| {
            let mut w = Writer::new();
            ask.write(&mut w).unwrap();
            ShareHeld::read(Reader::new(w.as_bytes()))
        };
        assert_eq!(bad(ShareHeld { kind: 2, ..ask }), Err(Status::BadSize));
        assert_eq!(bad(ShareHeld { key: 0, ..ask }), Err(Status::BadSize));
        assert_eq!(
            bad(ShareHeld {
                index: RECORDS as u32,
                ..ask
            }),
            Err(Status::BadSize)
        );
        let reply = |status: u32, held: Option<u32>| {
            let mut w = Writer::new();
            w.u32(status).unwrap();
            if let Some(held) = held {
                w.u32(held).unwrap();
            }
            w.as_bytes().to_vec()
        };
        assert_eq!(Held::read(&reply(0, Some(0))), Ok(Held::None));
        assert_eq!(Held::read(&reply(0, Some(1))), Ok(Held::Read));
        assert_eq!(Held::read(&reply(0, Some(2))), Ok(Held::Write));
        assert_eq!(
            Held::read(&reply(0, Some(3))),
            Err(Status::BadSize),
            "held 3"
        );
        assert_eq!(Held::read(&reply(0, None)), Err(Status::BadSize));
        assert_eq!(
            Held::read(&reply(STALE, None)),
            Err(Status::from_code(STALE))
        );
        let mut long = reply(0, Some(2));
        long.push(0);
        assert_eq!(Held::read(&long), Err(Status::BadSize));
        assert_eq!(Held::Write.word(), HELD_WRITE);
        assert_eq!(VERSION, 24);
    }

    #[test]
    fn waits_round_trip() {
        assert_eq!(Selector::of(-1, 300), Selector::Any);
        assert_eq!(Selector::of(0, 300), Selector::Group(300));
        assert_eq!(Selector::of(257, 300), Selector::Pid(257));
        assert_eq!(Selector::of(-260, 300), Selector::Group(260));
        for selector in [Selector::Any, Selector::Pid(9), Selector::Group(4)] {
            let start = WaitStart {
                selector,
                options: WNOHANG | WEXITED | WNOWAIT,
            };
            let mut w = Writer::new();
            start.write(&mut w).unwrap();
            assert_eq!(WaitStart::read(Reader::new(w.as_bytes())), Ok(start));
        }
        let mut w = Writer::new();
        w.u32(1).unwrap();
        w.u32(0).unwrap();
        w.u32(0).unwrap();
        assert_eq!(
            WaitStart::read(Reader::new(w.as_bytes())),
            Err(Status::BadSize),
            "pid 0"
        );
        for result in [
            WaitResult::Ended {
                pid: 300,
                end: End::Exited(7),
                uid: 0,
            },
            WaitResult::Ended {
                pid: 301,
                end: End::Signaled(SIGSEGV),
                uid: 65534,
            },
            WaitResult::Nothing,
            WaitResult::NoChild,
        ] {
            let mut w = Writer::new();
            result.write(&mut w).unwrap();
            assert_eq!(w.as_bytes().len(), 16);
            assert_eq!(WaitResult::read(w.as_bytes()), Ok(result));
        }
    }

    /// The reasons of PROCESS_STATE as wait reports them (decision 4 of
    /// the design of 5b).
    #[test]
    fn the_end_comes_from_the_kernels_reason() {
        let exited = |code| End::of(ProcessState::Exited { code });
        assert_eq!(exited(7), Some(End::Exited(7)));
        assert_eq!(exited(0), Some(End::Exited(0)));
        assert_eq!(exited(0x106), Some(End::Signaled(6)));
        assert_eq!(exited(0x100 | 15), Some(End::Signaled(15)));
        // With a core (WCOREDUMP).
        assert_eq!(exited(0x180 | 11), Some(End::Dumped(11)));
        assert_eq!(End::Dumped(11).wait_status(), 0x8B);
        assert_eq!(exited(0x180), Some(End::Exited(0x80)));
        // Out of the layer's two forms: the low 8 bits, an exit.
        assert_eq!(exited(0x100), Some(End::Exited(0)));
        assert_eq!(exited(0x100 | 65), Some(End::Exited(65)));
        assert_eq!(exited(0x206), Some(End::Exited(6)));
        assert_eq!(End::of(ProcessState::Killed), Some(End::Signaled(SIGKILL)));
        assert_eq!(End::of(ProcessState::Alive), None);
        let fault = |esr| {
            End::of(ProcessState::Fault {
                esr,
                far: 0,
                elr: 0,
            })
        };
        // A data abort from EL0, translation fault level 2: SIGSEGV.
        assert_eq!(fault(0x9200_0046), Some(End::Signaled(SIGSEGV)));
        assert_eq!(fault(0x8200_0006), Some(End::Signaled(SIGSEGV)));
        // An alignment fault, a misaligned PC and SP: SIGBUS.
        assert_eq!(fault(0x9200_0061), Some(End::Signaled(SIGBUS)));
        assert_eq!(fault(0x8a00_0000), Some(End::Signaled(SIGBUS)));
        assert_eq!(fault(0x9a00_0000), Some(End::Signaled(SIGBUS)));
        // An unknown instruction and an illegal execution state: SIGILL.
        assert_eq!(fault(0x0200_0000), Some(End::Signaled(SIGILL)));
        assert_eq!(fault(0x3a00_0000), Some(End::Signaled(SIGILL)));
        assert_eq!(End::Exited(7).wait_status(), 7 << 8);
        assert_eq!(End::Signaled(SIGSEGV).wait_status(), 11);
        assert_eq!(signal_name(6), "SIGABRT");
        assert_eq!(signal_name(15), "SIGTERM");
        assert_eq!(signal_name(40), "SIGRT");
    }

    #[test]
    fn names_and_listings_round_trip() {
        assert_eq!(&name_of(b"/bin/sleep")[..6], b"sleep\0");
        assert_eq!(&name_of(b"sleep")[..6], b"sleep\0");
        assert_eq!(&name_of(b"/bin/dir/")[..4], b"dir\0");
        assert_eq!(name_of(b"/bin/a-very-long-program-name")[15], 0);
        assert_eq!(name_of(b"/"), [0; NAME_LEN]);
        let listing = Listing {
            pid: 300,
            parent: 257,
            pgid: 300,
            sid: 256,
            uid: 1000,
            euid: 0,
            gid: 100,
            egid: 0,
            state: 1,
            tty: 1,
            cpu: 3,
            cpus: 0b1100,
            nice: -5,
            ticks: 1 << 40,
            memory: 3 << 20,
            threads: 0b101,
            name: name_of(b"/bin/sleep"),
        };
        let mut w = Writer::new();
        listing.write(&mut w).unwrap();
        assert_eq!(Listing::read(&mut Reader::new(w.as_bytes())), Ok(listing));
        let pool = Pool {
            total: 64 << 20,
            free: 5 << 20,
            retired: 1 << 33,
        };
        let mut w = Writer::new();
        pool.write(&mut w).unwrap();
        assert_eq!(Pool::read(&mut Reader::new(w.as_bytes())), Ok(pool));
    }

    #[test]
    fn spawn_start_and_set_id_round_trip() {
        let start = SpawnStart {
            flags: SPAWN_SETSIGMASK | SPAWN_RESETIDS,
            pgroup: 0,
            level: 30,
            mask: 1 << 9,
            default: 1 << 14,
            sched: 1 << 63 | 1 | 5 << 8,
            name: name_of(b"/bin/sleep"),
        };
        let mut w = Writer::new();
        start.write(&mut w).unwrap();
        assert_eq!(SpawnStart::read(Reader::new(w.as_bytes())), Ok(start));
        assert_eq!(&start.name[..6], b"sleep\0");
        let mut high = w.as_bytes().to_vec();
        high[8] = 64;
        assert_eq!(SpawnStart::read(Reader::new(&high)), Err(Status::BadSize));
        let set = SetId {
            ticket: 7 << 8 | 2,
            pid: 300,
            image: 1,
            uid: 0,
            gid: NO_ID,
        };
        let mut w = Writer::new();
        set.write(&mut w).unwrap();
        assert_eq!(SetId::read(Reader::new(w.as_bytes())), Ok(set));
        let none = SetId { uid: NO_ID, ..set };
        let mut w = Writer::new();
        none.write(&mut w).unwrap();
        assert_eq!(SetId::read(Reader::new(w.as_bytes())), Err(Status::BadSize));
        let fork = ForkStart {
            level: 30,
            ignored: 1 << 1,
            caught: 1 << 9,
            flags: PAGE_NOCLDSTOP,
        };
        let mut w = Writer::new();
        fork.write(&mut w).unwrap();
        assert_eq!(ForkStart::read(Reader::new(w.as_bytes())), Ok(fork));
        let mut bad = w.as_bytes().to_vec();
        bad[20] = 8;
        assert_eq!(ForkStart::read(Reader::new(&bad)), Err(Status::BadSize));
        // Only a notary label with SET_ID may send SetId.
        assert!(may_set_id(NOTARY | SET_ID | 7));
        assert!(!may_set_id(NOTARY | 7));
        assert!(!may_set_id(1 << 63 | NOTARY | SET_ID));
        assert!(is_notary(NOTARY | SET_ID | 7));
    }
}
