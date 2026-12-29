// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The message queues, semaphores and shared memory segments of the
//! service (proto_pipe::ipc). The POSIX message queues are named
//! (`/name`) and opened for a description of the third kind (an `Sock`
//! slot of kind MQ_KIND, so that fork, exec, dup, close and the limits of
//! sessions are a socket's); the XSI queues and semaphore sets are found
//! by a key and named by an id; both kinds of queue share one pool of
//! messages, a table of 16 queues and the lists of operations that wait.
//! The named semaphores of POSIX are semaphore sets of one semaphore with a
//! name. A shared memory segment is an accounting entry: its pages are a
//! file of `/dev/shm` that the layer makes and maps.
//!
//! An operation that waits (a send to a full queue, a receive from an
//! empty one, a `semop` that would block) is told to wait at the queue of
//! its object (`QUEUE_BASE + object`): any change of the object wakes the
//! whole list of eight, and each woken operation asks again. A session
//! that goes leaves its semaphore adjustments (SEM_UNDO), its attachments
//! of segments and its opens of named semaphores to `step`, which lets go
//! of one in a step. Every operation here is O(1) or bounded by the tables.

use super::*;
use proto_pipe::ipc::{
    Answer, Call, Cred, MQ_KIND, NAME_MAX, NSEM_VALUE_MAX, TEXT_MAX, WORDS_MAX, Who, op,
};

/// The queues of POSIX and XSI together.
pub const QUEUES: usize = 16;
/// The semaphore sets, named semaphores among them.
pub const SEMSETS: usize = 8;
/// The shared memory segments.
pub const SEGS: usize = 8;
/// The messages of all queues together.
pub const MSGS: usize = 64;
/// The messages one XSI queue holds at most; a POSIX queue holds up to
/// `mq_maxmsg`, which is at most the pool (MSGS).
pub const QUEUE_MSGS: usize = 16;
/// The semaphores of a set at most.
pub const SEMS_MAX: usize = 16;
/// {SEMVMX}: XSI sets use unsigned shorts in GETALL and SETALL.
pub const SEM_VALUE_MAX: u32 = 32767;
/// The operations of one `semop` at most.
pub const SEMOPS_MAX: usize = 8;
/// The largest segment, in bytes.
pub const SHM_MAX: u64 = 1 << 20;
/// The default and the largest {MSGMNB} of an XSI queue.
pub const QBYTES_DEFAULT: u32 = 8192;
pub const QBYTES_MAX: u32 = 16384;
/// The objects of a kind one root made at most.
pub const ROOT_OBJECTS: usize = 8;
/// The semaphore adjustments, and the attachments and opens, the service
/// keeps at most.
pub const UNDO_MAX: usize = 32;
pub const HOLD_MAX: usize = 48;
/// The number of the queue of the waits: after the pipes' and the sockets'.
pub const QUEUE_BASE: u32 = (DESCRIPTIONS + SOCKETS) as u32;
/// The waits of IPC objects: a queue each, then a semaphore set each.
pub const WAIT_QUEUES: usize = QUEUES + SEMSETS + 1;
/// The messages the queues of one root hold at most, of the 64: a root that
/// has its share waits for the pool, which any release wakes.
pub const ROOT_MSGS: usize = 32;
/// The files of freed segments a session that did not remove them is told
/// of (so that it removes them).
pub const REAP_MAX: usize = 16;

/// The id of the endpoint an IPC operation is taken for: no real
/// description has bit 29.
pub const IPC_TAG: u32 = 1 << 29;

/// The operations that wait the service counts: receivers (a notification
/// of a queue is not sent while one waits) and `semop`s (GETNCNT, GETZCNT).
pub const BLOCKED_MAX: usize = 128;
/// The wakes of departed waiters by address that wait for a step.
const ORPHANS_MAX: usize = 32;

// Linux's numbers, relibc's.
const EPERM: u32 = 1;
const ENOENT: u32 = 2;
const E2BIG: u32 = 7;
const EBADF: u32 = 9;
const EAGAIN: u32 = 11;
const ENOMEM: u32 = 12;
const EACCES: u32 = 13;
const EBUSY: u32 = 16;
const EEXIST: u32 = 17;
const EINVAL: u32 = 22;
const ENOSPC: u32 = 28;
const ERANGE: u32 = 34;
const ENOMSG: u32 = 42;
const EIDRM: u32 = 43;
const EFBIG: u32 = 27;
const EOVERFLOW: u32 = 75;
const EMSGSIZE: u32 = 90;

const fn fail(errno: u32) -> u32 {
    proto_pipe::ipc::ERRNO + errno
}

// The values the library sends (Linux's, relibc's).
const O_ACCMODE: u64 = 3;
const O_CREAT: u64 = 0o100;
const O_EXCL: u64 = 0o200;
const O_NONBLOCK: u64 = 0o4000;
const IPC_CREAT: u64 = 0o1000;
const IPC_EXCL: u64 = 0o2000;
const IPC_NOWAIT: u64 = 0o4000;
const MSG_NOERROR: u64 = 0o10000;
const MSG_EXCEPT: u64 = 0o20000;
const SEM_UNDO: i64 = 0x1000;
const IPC_RMID: u64 = 0;
const IPC_SET: u64 = 1;
const IPC_STAT: u64 = 2;
const GETPID: u64 = 11;
const GETVAL: u64 = 12;
const GETALL: u64 = 13;
const GETNCNT: u64 = 14;
const GETZCNT: u64 = 15;
const SETVAL: u64 = 16;
const SETALL: u64 = 17;
const SHM_RDONLY: u64 = 0o10000;
const MQ_PRIO_MAX: u64 = 32768;
const NIL: u8 = 255;

/// What an operation gives besides its status: the words and the bytes of
/// its answer.
pub struct Out {
    pub words: [u64; WORDS_MAX],
    pub n: usize,
    pub bytes: [u8; TEXT_MAX],
    pub len: usize,
}

impl Out {
    pub const fn new() -> Out {
        Out {
            words: [0; WORDS_MAX],
            n: 0,
            bytes: [0; TEXT_MAX],
            len: 0,
        }
    }

    fn word(&mut self, v: u64) {
        self.words[self.n] = v;
        self.n += 1;
    }

    pub fn answer(&self) -> Answer<'_> {
        Answer::new(&self.words[..self.n], &self.bytes[..self.len])
    }
}

impl Default for Out {
    fn default() -> Self {
        Out::new()
    }
}

/// Which wait an operation makes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Block {
    Plain,
    /// A receive from a queue of POSIX.
    Recv,
    /// A `semop` on a semaphore (and whether for it to be zero).
    Sem(u8, bool),
    /// A `sem_wait` on a named semaphore, at the level of the thread that
    /// waits (the greater the more urgent). It is kept in `blocked` only:
    /// no place of the eight of a wait queue is taken, and a post wakes the
    /// one that is first by level, then by age (`named_balance`).
    Named(u8),
    /// A wait by address on a word of shared memory, at the level of the
    /// waiting thread. It is kept in `blocked` only, like `Named`; the word
    /// is in `Ipc::words` at the place of the operation.
    Addr(u8),
}

/// A word of memory several processes share: the kind of its object's key
/// (0 a file, 1 anonymous memory), the key and the offset in the object.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Word {
    kind: u64,
    key: u64,
    off: u64,
}

impl Word {
    const ZERO: Word = Word {
        kind: 0,
        key: 0,
        off: 0,
    };
}

/// What a call came to: done, or to wait at a queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    Done,
    Wait { queue: u32, block: Block },
}

#[derive(Clone, Copy)]
struct Perm {
    key: i32,
    uid: u32,
    gid: u32,
    cuid: u32,
    cgid: u32,
    mode: u16,
}

impl Perm {
    const NONE: Perm = Perm {
        key: 0,
        uid: 0,
        gid: 0,
        cuid: 0,
        cgid: 0,
        mode: 0,
    };

    fn new(key: i32, cred: &Cred, mode: u64) -> Perm {
        Perm {
            key,
            uid: cred.uid,
            gid: cred.gid,
            cuid: cred.uid,
            cgid: cred.gid,
            mode: (mode & 0o777) as u16,
        }
    }

    /// Whether `cred` may read (`read`) and write (`write`).
    fn allows(&self, cred: &Cred, read: bool, write: bool) -> bool {
        if cred.uid == 0 {
            return true;
        }
        let bits = if cred.uid == self.uid || cred.uid == self.cuid {
            self.mode >> 6
        } else if cred.gid == self.gid || cred.gid == self.cgid {
            self.mode >> 3
        } else {
            self.mode
        } & 7;
        (!read || bits & 4 != 0) && (!write || bits & 2 != 0)
    }

    /// Whether `cred` owns the object (RMID, SET).
    fn owns(&self, cred: &Cred) -> bool {
        cred.uid == 0 || cred.uid == self.uid || cred.uid == self.cuid
    }

    fn put(&self, out: &mut Out, seq: u32) {
        out.word(self.key as u32 as u64);
        out.word(u64::from(self.uid));
        out.word(u64::from(self.gid));
        out.word(u64::from(self.cuid));
        out.word(u64::from(self.cgid));
        out.word(u64::from(self.mode));
        out.word(u64::from(seq));
    }
}

#[derive(Clone, Copy)]
struct Msg {
    used: bool,
    next: u8,
    /// The priority of a POSIX message, the type of an XSI one.
    tag: i64,
    len: u16,
    data: [u8; TEXT_MAX],
}

impl Msg {
    const FREE: Msg = Msg {
        used: false,
        next: NIL,
        tag: 0,
        len: 0,
        data: [0; TEXT_MAX],
    };
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Notify {
    None,
    /// Registered by the description in the slot, under a number of its own.
    Armed(u8, u32),
}

impl Notify {
    /// Whether the description in slot `i` made the registration.
    fn is_of(self, i: usize) -> bool {
        matches!(self, Notify::Armed(d, _) if usize::from(d) == i)
    }
}

/// The notices of one queue that were sent and wait for their threads.
const FIRED: usize = 4;

#[derive(Clone, Copy)]
struct Queue {
    live: bool,
    era: u32,
    /// A queue of POSIX (named, opened) and not an XSI one.
    mq: bool,
    perm: Perm,
    name: [u8; NAME_MAX + 1],
    name_len: u8,
    unlinked: bool,
    opens: u16,
    maxmsg: u16,
    msgsize: u16,
    qbytes: u32,
    head: u8,
    tail: u8,
    count: u8,
    bytes: u32,
    stime: i64,
    rtime: i64,
    ctime: i64,
    lspid: u32,
    lrpid: u32,
    waiters: End,
    notify: Notify,
    /// The registrations a message ended, by slot and number (0: none): the
    /// next one may be made at once.
    fired: [(u8, u32); FIRED],
    root: u64,
}

impl Queue {
    const FREE: Queue = Queue {
        live: false,
        era: 0,
        mq: false,
        perm: Perm::NONE,
        name: [0; NAME_MAX + 1],
        name_len: 0,
        unlinked: false,
        opens: 0,
        maxmsg: 0,
        msgsize: 0,
        qbytes: 0,
        head: NIL,
        tail: NIL,
        count: 0,
        bytes: 0,
        stime: 0,
        rtime: 0,
        ctime: 0,
        lspid: 0,
        lrpid: 0,
        waiters: End::NONE,
        notify: Notify::None,
        fired: [(0, 0); FIRED],
        root: 0,
    };

    fn has_name(&self, name: &[u8]) -> bool {
        self.live && self.mq && !self.unlinked && &self.name[..usize::from(self.name_len)] == name
    }
}

#[derive(Clone, Copy)]
struct SemSet {
    live: bool,
    era: u32,
    /// A named semaphore of POSIX.
    named: bool,
    named_value: u32,
    perm: Perm,
    name: [u8; NAME_MAX + 1],
    name_len: u8,
    unlinked: bool,
    opens: u16,
    nsems: u8,
    vals: [u16; SEMS_MAX],
    pids: [u32; SEMS_MAX],
    otime: i64,
    ctime: i64,
    waiters: End,
    root: u64,
}

impl SemSet {
    const FREE: SemSet = SemSet {
        live: false,
        era: 0,
        named: false,
        named_value: 0,
        perm: Perm::NONE,
        name: [0; NAME_MAX + 1],
        name_len: 0,
        unlinked: false,
        opens: 0,
        nsems: 0,
        vals: [0; SEMS_MAX],
        pids: [0; SEMS_MAX],
        otime: 0,
        ctime: 0,
        waiters: End::NONE,
        root: 0,
    };
}

#[derive(Clone, Copy)]
struct Seg {
    live: bool,
    era: u32,
    perm: Perm,
    size: u64,
    serial: u64,
    cpid: u32,
    lpid: u32,
    nattch: u16,
    atime: i64,
    dtime: i64,
    ctime: i64,
    /// IPC_RMID came while it was attached: it goes with the last detach.
    removed: bool,
    root: u64,
}

impl Seg {
    const FREE: Seg = Seg {
        live: false,
        era: 0,
        perm: Perm::NONE,
        size: 0,
        serial: 0,
        cpid: 0,
        lpid: 0,
        nattch: 0,
        atime: 0,
        dtime: 0,
        ctime: 0,
        removed: false,
        root: 0,
    };
}

/// Why the operations of a `semop` do not go through.
enum Try {
    /// An operation waits for the semaphore (and whether for zero).
    Block(usize, bool),
    /// An operation with IPC_NOWAIT would wait.
    Again,
    /// A value would pass {SEMVMX}.
    Range,
}

/// A semaphore adjustment of a session (SEM_UNDO).
#[derive(Clone, Copy)]
struct Undo {
    used: bool,
    dying: bool,
    label: u64,
    set: u8,
    era: u32,
    num: u8,
    adj: i32,
}

/// What a session holds of an object that has no description: segments it
/// attached and named semaphores it opened.
#[derive(Clone, Copy)]
struct Hold {
    used: bool,
    dying: bool,
    sem: bool,
    label: u64,
    obj: u8,
    era: u32,
    count: u16,
}

/// An operation that waits and is counted.
#[derive(Clone, Copy)]
struct Blocked {
    used: bool,
    label: u64,
    key: u64,
    /// The wait queue it waits at.
    queue: u32,
    block: Block,
    /// The order of a named semaphore's waiters: when it began to wait.
    seq: u64,
    /// What a named semaphore's waiter has had of the semaphore.
    state: Wait,
}

/// The state of a waiter for a named semaphore.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wait {
    /// In the queue.
    Waiting,
    /// A post gave it the unit directly: its take returns without waiting and
    /// the value is not touched. A waiter that leaves holding the unit
    /// passes it on.
    Granted,
    /// Its take took the unit.
    Taken,
    /// The semaphore went under it; it is to be told (one in each step), and
    /// whether it was told.
    Gone,
    GoneTold,
    /// (A wait by address.) The wake of a waiter that left was passed to
    /// it, and a step is to tell it: its take returns without waiting.
    Handed,
}

pub struct Ipc {
    queues: [Queue; QUEUES],
    sems: [SemSet; SEMSETS],
    segs: [Seg; SEGS],
    msgs: [Msg; MSGS],
    undo: [Undo; UNDO_MAX],
    holds: [Hold; HOLD_MAX],
    blocked: [Blocked; BLOCKED_MAX],
    /// The places of `blocked` in use: the common case, none, costs nothing.
    counted: u8,
    /// The age the next waiter of a named semaphore gets.
    wait_seq: u64,
    /// The units of a named semaphore to hand to a waiter (or to the value)
    /// that the end of a granted waiter left, and the semaphores that have
    /// waiters to tell they went: `step` does one of them in each step, so
    /// that no step wakes many.
    owed: [u8; SEMSETS],
    gone_sets: u8,
    /// The waiters by address in the state Handed: steps are due.
    addr_pending: u16,
    /// The words the waiters by address wait on, at their places in
    /// `blocked`; the word of the start that `note_wait` is to place.
    words: [Word; BLOCKED_MAX],
    start_word: Word,
    /// The words whose wake a session that went held: a step passes each on
    /// (one search in a step), `ORPHANS_MAX` at most; past that the search
    /// is made at once.
    orphans: [Word; ORPHANS_MAX],
    orphans_len: u8,
    /// The places of segments whose file's removal the file service has not
    /// taken: a new segment does not get them.
    busy_segs: u8,
    /// The senders that wait for the pool of messages.
    pool: End,
    /// The jobs of the files of segments (module `proto_pipe::jobs`): the
    /// owner, group and mode a file is to get, one for each file, and the
    /// files to remove.
    own: [Option<(u64, u32, u32, u32)>; SEGS],
    removals: [(u64, u8); REAP_MAX],
    removals_len: u8,
    /// A job was made with nobody to call the file service for it.
    notify_due: bool,
    /// The number of the last registration for a queue's notice.
    registrations: u32,
    dying: u16,
}

const UNDO_FREE: Undo = Undo {
    used: false,
    dying: false,
    label: 0,
    set: 0,
    era: 0,
    num: 0,
    adj: 0,
};
const HOLD_FREE: Hold = Hold {
    used: false,
    dying: false,
    sem: false,
    label: 0,
    obj: 0,
    era: 0,
    count: 0,
};
const BLOCKED_FREE: Blocked = Blocked {
    used: false,
    label: 0,
    key: 0,
    queue: 0,
    block: Block::Plain,
    seq: 0,
    state: Wait::Waiting,
};

fn id_of(slot: usize, era: u32) -> u64 {
    ((u64::from(era) & 0xffff) << 5 | slot as u64) + 1
}

fn split_id(id: u64) -> Option<(usize, u32)> {
    let v = id.checked_sub(1)?;
    (v < 1 << 21).then_some(((v & 31) as usize, (v >> 5) as u32))
}

impl Default for Ipc {
    fn default() -> Self {
        Ipc::new()
    }
}

impl Ipc {
    /// What `new` makes, in place in zeroed memory.
    ///
    /// # Safety
    /// `at` is valid for writes, exclusive and zeroed.
    pub(super) unsafe fn initialize_at(at: *mut Ipc) {
        use core::ptr::addr_of_mut;
        // SAFETY: each field is in bounds and written once.
        unsafe {
            crate::fill(addr_of_mut!((*at).queues), Queue::FREE);
            crate::fill(addr_of_mut!((*at).sems), SemSet::FREE);
            crate::fill(addr_of_mut!((*at).segs), Seg::FREE);
            crate::fill(addr_of_mut!((*at).msgs), Msg::FREE);
            crate::fill(addr_of_mut!((*at).undo), UNDO_FREE);
            crate::fill(addr_of_mut!((*at).holds), HOLD_FREE);
            crate::fill(addr_of_mut!((*at).blocked), BLOCKED_FREE);
            addr_of_mut!((*at).pool).write(End::NONE);
        }
    }

    pub const fn new() -> Ipc {
        Ipc {
            queues: [Queue::FREE; QUEUES],
            sems: [SemSet::FREE; SEMSETS],
            segs: [Seg::FREE; SEGS],
            msgs: [Msg::FREE; MSGS],
            undo: [UNDO_FREE; UNDO_MAX],
            holds: [HOLD_FREE; HOLD_MAX],
            blocked: [BLOCKED_FREE; BLOCKED_MAX],
            counted: 0,
            wait_seq: 0,
            owed: [0; SEMSETS],
            gone_sets: 0,
            addr_pending: 0,
            words: [Word {
                kind: 0,
                key: 0,
                off: 0,
            }; BLOCKED_MAX],
            start_word: Word::ZERO,
            orphans: [Word::ZERO; ORPHANS_MAX],
            orphans_len: 0,
            busy_segs: 0,
            pool: End::NONE,
            own: [None; SEGS],
            removals: [(0, 0); REAP_MAX],
            removals_len: 0,
            notify_due: false,
            registrations: 0,
            dying: 0,
        }
    }

    /// The list of operations that wait at the wait queue `queue`.
    pub(super) fn queue_waiters(&mut self, queue: u32) -> Result<&mut End, u32> {
        let at = (queue as usize)
            .checked_sub(QUEUE_BASE as usize)
            .filter(|&at| at < WAIT_QUEUES)
            .ok_or(BAD_FD)?;
        if at == QUEUES + SEMSETS {
            Ok(&mut self.pool)
        } else if at < QUEUES {
            let q = &mut self.queues[at];
            if !q.live {
                return Err(BAD_FD);
            }
            Ok(&mut q.waiters)
        } else {
            let s = &mut self.sems[at - QUEUES];
            if !s.live {
                return Err(BAD_FD);
            }
            Ok(&mut s.waiters)
        }
    }

    fn queue_number(slot: usize) -> u32 {
        QUEUE_BASE + slot as u32
    }

    fn set_number(slot: usize) -> u32 {
        QUEUE_BASE + (QUEUES + slot) as u32
    }

    // ---- the pool of messages and the list of a queue ----

    fn msg_alloc(&mut self) -> Option<usize> {
        self.msgs.iter().position(|m| !m.used)
    }

    fn live_msgs(&self) -> usize {
        self.msgs.iter().filter(|m| m.used).count()
    }

    /// The wait queue of the pool of messages.
    fn pool_number() -> u32 {
        QUEUE_BASE + (QUEUES + SEMSETS) as u32
    }

    /// Whether the pool has no place for another message of the queue `q`:
    /// all 64 are in use, or the queues of its root hold their share.
    fn pool_full(&self, q: usize) -> bool {
        let root = self.queues[q].root;
        let held: usize = self
            .queues
            .iter()
            .filter(|x| x.live && x.root == root)
            .map(|x| usize::from(x.count))
            .sum();
        held >= ROOT_MSGS || self.live_msgs() >= MSGS
    }

    /// The senders that wait for the pool wake: a message went.
    fn wake_pool(&self, wakes: &mut Wakes) {
        Self::wake(self.pool.waiters, wakes);
    }

    /// The file of the segment `serial` is to get this owner, group and
    /// mode; a later job of the file replaces the earlier.
    fn job_own(&mut self, serial: u64, uid: u32, gid: u32, mode: u32) {
        let job = Some((serial, uid, gid, mode));
        let at = self
            .own
            .iter()
            .position(|j| j.is_some_and(|j| j.0 == serial))
            .or_else(|| self.own.iter().position(Option::is_none))
            .unwrap_or(0);
        self.own[at] = job;
        self.notify_due = true;
    }

    /// The segment `serial` in place `slot` is freed: its file is to be
    /// removed (the jobs that change it go). The place is not given to
    /// another segment until the file service has taken the job, so the jobs
    /// of removal are never more than the places and none is dropped.
    fn job_remove(&mut self, slot: usize, serial: u64) {
        for j in &mut self.own {
            if j.is_some_and(|j| j.0 == serial) {
                *j = None;
            }
        }
        debug_assert!(usize::from(self.removals_len) < REAP_MAX);
        self.removals[usize::from(self.removals_len)] = (serial, slot as u8);
        self.removals_len += 1;
        self.busy_segs |= 1 << slot;
        self.notify_due = true;
    }

    /// Whether jobs are waiting for the file service.
    pub fn jobs_left(&self) -> bool {
        self.removals_len != 0 || self.own.iter().any(Option::is_some)
    }

    /// Up to JOBS_MAX jobs, the changes first, and whether jobs are left.
    pub fn take_jobs(
        &mut self,
    ) -> (
        [Option<proto_pipe::jobs::Job>; proto_pipe::jobs::JOBS_MAX],
        bool,
    ) {
        use proto_pipe::jobs::{JOBS_MAX, Job};
        let mut out = [None; JOBS_MAX];
        let mut n = 0;
        for j in &mut self.own {
            if n == JOBS_MAX {
                break;
            }
            if let Some((serial, uid, gid, mode)) = j.take() {
                out[n] = Some(Job::Own {
                    serial,
                    uid,
                    gid,
                    mode,
                });
                n += 1;
            }
        }
        while n < JOBS_MAX && self.removals_len != 0 {
            let (serial, slot) = self.removals[0];
            out[n] = Some(Job::Remove { serial });
            self.busy_segs &= !(1 << slot);
            n += 1;
            self.removals.copy_within(1.., 0);
            self.removals_len -= 1;
        }
        (out, self.jobs_left())
    }

    /// Whether the file service is to be told of jobs.
    pub fn notify_pending(&self) -> bool {
        self.notify_due
    }

    /// The file service was told.
    pub fn notify_done(&mut self) {
        self.notify_due = false;
    }

    /// Puts a message at the end of the list of queue `q`, or before the
    /// first message of a lower tag when `by_tag` (POSIX priorities).
    fn enqueue(&mut self, q: usize, tag: i64, bytes: &[u8], by_tag: bool) -> bool {
        let Some(m) = self.msg_alloc() else {
            return false;
        };
        self.msgs[m] = Msg {
            used: true,
            next: NIL,
            tag,
            len: bytes.len() as u16,
            data: {
                let mut data = [0; TEXT_MAX];
                data[..bytes.len()].copy_from_slice(bytes);
                data
            },
        };
        let queue = &mut self.queues[q];
        // Where it goes: after the last message whose tag is not lower.
        let mut before = NIL;
        let mut at = queue.head;
        if by_tag {
            while at != NIL && self.msgs[usize::from(at)].tag >= tag {
                before = at;
                at = self.msgs[usize::from(at)].next;
            }
        } else {
            before = queue.tail;
            at = NIL;
        }
        self.msgs[m].next = at;
        if before == NIL {
            queue.head = m as u8;
        } else {
            self.msgs[usize::from(before)].next = m as u8;
        }
        if at == NIL {
            queue.tail = m as u8;
        }
        queue.count += 1;
        queue.bytes += bytes.len() as u32;
        true
    }

    /// Takes message `m`, whose predecessor in the list is `before`, out of
    /// queue `q`.
    fn unlink(&mut self, q: usize, before: u8, m: u8) {
        let next = self.msgs[usize::from(m)].next;
        let queue = &mut self.queues[q];
        if before == NIL {
            queue.head = next;
        } else {
            self.msgs[usize::from(before)].next = next;
        }
        if queue.tail == m {
            queue.tail = before;
        }
        queue.count -= 1;
        queue.bytes -= u32::from(self.msgs[usize::from(m)].len);
        self.msgs[usize::from(m)] = Msg::FREE;
    }

    fn free_messages(&mut self, q: usize) {
        let mut at = self.queues[q].head;
        while at != NIL {
            let next = self.msgs[usize::from(at)].next;
            self.msgs[usize::from(at)] = Msg::FREE;
            at = next;
        }
        let queue = &mut self.queues[q];
        queue.head = NIL;
        queue.tail = NIL;
        queue.count = 0;
        queue.bytes = 0;
    }

    fn queue_free(&mut self, q: usize) -> [Option<Waiter>; WAITERS] {
        self.free_messages(q);
        let queue = &mut self.queues[q];
        let waiters = queue.waiters.waiters;
        let era = queue.era;
        *queue = Queue::FREE;
        queue.era = era;
        waiters
    }

    fn root_count(&self, root: u64, f: impl Fn(&Queue) -> bool) -> usize {
        self.queues
            .iter()
            .filter(|q| q.live && q.root == root && f(q))
            .count()
    }

    fn queue_alloc(&mut self, mq: bool, root: u64) -> Result<usize, u32> {
        if self.root_count(root, |q| q.mq == mq) >= ROOT_OBJECTS {
            return Err(fail(ENOSPC));
        }
        let q = self
            .queues
            .iter()
            .position(|q| !q.live)
            .ok_or(fail(ENOSPC))?;
        let era = self.queues[q].era.wrapping_add(1);
        self.queues[q] = Queue {
            live: true,
            era,
            mq,
            root,
            ..Queue::FREE
        };
        Ok(q)
    }

    /// The live XSI queue of the id, EIDRM for one that went when `retry`.
    fn msg_queue(&self, id: u64, retry: bool) -> Result<usize, u32> {
        let gone = if retry { fail(EIDRM) } else { fail(EINVAL) };
        let (q, era) = split_id(id).ok_or(fail(EINVAL))?;
        let queue = self.queues.get(q).ok_or(fail(EINVAL))?;
        if !queue.live || queue.mq || queue.era & 0xffff != era & 0xffff {
            return Err(gone);
        }
        Ok(q)
    }

    fn sem_set(&self, id: u64, retry: bool) -> Result<usize, u32> {
        let gone = if retry { fail(EIDRM) } else { fail(EINVAL) };
        let (s, era) = split_id(id).ok_or(fail(EINVAL))?;
        let set = self.sems.get(s).ok_or(fail(EINVAL))?;
        if !set.live || set.era & 0xffff != era & 0xffff {
            return Err(gone);
        }
        Ok(s)
    }

    fn segment(&self, id: u64) -> Result<usize, u32> {
        let (g, era) = split_id(id).ok_or(fail(EINVAL))?;
        let seg = self.segs.get(g).ok_or(fail(EINVAL))?;
        if !seg.live || seg.era & 0xffff != era & 0xffff {
            return Err(fail(EINVAL));
        }
        Ok(g)
    }

    // ---- the tables of the sessions' holds ----

    fn hold_find(&mut self, label: u64, sem: bool, obj: usize, era: u32) -> Option<usize> {
        self.holds.iter().position(|h| {
            h.used
                && !h.dying
                && h.label == label
                && h.sem == sem
                && usize::from(h.obj) == obj
                && h.era == era
        })
    }

    fn hold_add(&mut self, label: u64, sem: bool, obj: usize, era: u32) -> Result<(), u32> {
        if let Some(h) = self.hold_find(label, sem, obj, era) {
            self.holds[h].count += 1;
            return Ok(());
        }
        let h = self
            .holds
            .iter()
            .position(|h| !h.used)
            .ok_or(fail(ENOMEM))?;
        self.holds[h] = Hold {
            used: true,
            dying: false,
            sem,
            label,
            obj: obj as u8,
            era,
            count: 1,
        };
        Ok(())
    }

    /// One hold of the session less; whether it had one.
    fn hold_drop(&mut self, label: u64, sem: bool, obj: usize, era: u32) -> bool {
        let Some(h) = self.hold_find(label, sem, obj, era) else {
            return false;
        };
        self.holds[h].count -= 1;
        if self.holds[h].count == 0 {
            self.holds[h] = HOLD_FREE;
        }
        true
    }

    // ---- semaphores ----

    /// Whether the operations `ops` (num, op, flags) go through on `vals`;
    /// the values they leave in `vals` when so.
    fn sem_try(vals: &mut [u16; SEMS_MAX], ops: &[(usize, i64, i64)]) -> Result<(), Try> {
        for &(num, delta, flags) in ops {
            let nowait = flags as u64 & IPC_NOWAIT != 0;
            if delta == 0 {
                if vals[num] != 0 {
                    return Err(if nowait {
                        Try::Again
                    } else {
                        Try::Block(num, true)
                    });
                }
            } else if delta > 0 {
                let v = i64::from(vals[num]) + delta;
                if v > i64::from(SEM_VALUE_MAX) {
                    return Err(Try::Range);
                }
                vals[num] = v as u16;
            } else {
                let v = i64::from(vals[num]) + delta;
                if v < 0 {
                    return Err(if nowait {
                        Try::Again
                    } else {
                        Try::Block(num, false)
                    });
                }
                vals[num] = v as u16;
            }
        }
        Ok(())
    }

    fn undo_add(
        &mut self,
        label: u64,
        set: usize,
        era: u32,
        num: usize,
        adj: i32,
    ) -> Result<(), u32> {
        let found = self.undo.iter().position(|u| {
            u.used
                && !u.dying
                && u.label == label
                && usize::from(u.set) == set
                && u.era == era
                && usize::from(u.num) == num
        });
        let at = match found {
            Some(at) => at,
            None => {
                if adj == 0 {
                    return Ok(());
                }
                let at = self.undo.iter().position(|u| !u.used).ok_or(fail(ENOSPC))?;
                self.undo[at] = Undo {
                    used: true,
                    dying: false,
                    label,
                    set: set as u8,
                    era,
                    num: num as u8,
                    adj: 0,
                };
                at
            }
        };
        self.undo[at].adj += adj;
        if self.undo[at].adj == 0 {
            self.undo[at] = UNDO_FREE;
        }
        Ok(())
    }

    fn semwait_count(&self, set: usize, num: usize, zero: bool) -> u64 {
        if self.counted == 0 {
            return 0;
        }
        let queue = Self::set_number(set);
        self.blocked
            .iter()
            .filter(|b| b.used && b.queue == queue && b.block == Block::Sem(num as u8, zero))
            .count() as u64
    }

    /// Whether a receiver waits at queue `q`.
    fn recv_waiting(&self, q: usize) -> bool {
        if self.counted == 0 {
            return false;
        }
        let queue = Self::queue_number(q);
        self.blocked
            .iter()
            .any(|b| b.used && b.queue == queue && b.block == Block::Recv)
    }

    /// The place of the operation `key` in `blocked`: the service's keys
    /// carry the number of the operation (1 to 128) in their low half.
    fn blocked_place(key: u64) -> Option<usize> {
        let at = (key & 0xffff_ffff).checked_sub(1)? as usize;
        (at < BLOCKED_MAX).then_some(at)
    }

    /// Notes that the operation (`label`, `key`) waits, for the counts.
    pub fn note_wait(&mut self, label: u64, key: u64, queue: u32, block: Block) {
        if block == Block::Plain {
            return;
        }
        if let Some(at) = Self::blocked_place(key) {
            if !self.blocked[at].used {
                self.counted += 1;
            }
            self.blocked[at] = Blocked {
                used: true,
                label,
                key,
                queue,
                block,
                seq: self.wait_seq,
                state: Wait::Waiting,
            };
            if let Block::Addr(_) = block {
                self.words[at] = self.start_word;
            }
            self.wait_seq += 1;
        }
    }

    /// The operation (`label`, `key`) waits no more. A waiter for a named
    /// semaphore that leaves holding the unit a post gave it hands the unit on
    /// (one scan, one wake).
    pub fn wait_done(&mut self, label: u64, key: u64, wakes: &mut Wakes) {
        if let Some(at) = Self::blocked_place(key) {
            let b = &mut self.blocked[at];
            if b.used && b.label == label && b.key == key {
                let (queue, block, state) = (b.queue, b.block, b.state);
                *b = BLOCKED_FREE;
                self.counted -= 1;
                if let Block::Addr(_) = block {
                    // A waiter that leaves holding the wake hands it on.
                    let word = self.words[at];
                    if state == Wait::Handed {
                        self.addr_pending -= 1;
                    }
                    if matches!(state, Wait::Granted | Wait::Handed) {
                        self.hand_addr(word, Some(wakes));
                    }
                }
                if matches!(block, Block::Named(_))
                    && state == Wait::Granted
                    && let Some(s) = Self::set_of(queue)
                {
                    self.pass_on(s, wakes);
                }
            }
        }
    }

    /// Every operation of the session waits no more. The units its granted
    /// waiters held are owed to the others: `step` hands them on.
    pub fn forget(&mut self, label: u64) {
        if self.counted == 0 {
            return;
        }
        for at in 0..BLOCKED_MAX {
            let b = &mut self.blocked[at];
            if !(b.used && b.label == label) {
                continue;
            }
            if let Block::Named(_) = b.block
                && b.state == Wait::Granted
                && let Some(s) = Self::set_of(b.queue)
            {
                self.owed[s] += 1;
            }
            if let Block::Addr(_) = b.block
                && matches!(b.state, Wait::Granted | Wait::Handed)
            {
                // The wake it held goes on in a step, the search there.
                if b.state == Wait::Handed {
                    self.addr_pending -= 1;
                }
                let word = self.words[at];
                if usize::from(self.orphans_len) < ORPHANS_MAX {
                    self.orphans[usize::from(self.orphans_len)] = word;
                    self.orphans_len += 1;
                } else {
                    self.hand_addr(word, None);
                }
            }
            self.blocked[at] = BLOCKED_FREE;
            self.counted -= 1;
        }
    }

    /// The slot of the named semaphore the wait queue `queue` is of.
    fn set_of(queue: u32) -> Option<usize> {
        queue
            .checked_sub(Self::set_number(0))
            .map(|d| d as usize)
            .filter(|&s| s < SEMSETS)
    }

    /// The waiter of the named semaphore in slot `s` that comes first: the
    /// greater level, the older among equals. O(BLOCKED_MAX).
    fn first_waiter(&self, s: usize) -> Option<usize> {
        let queue = Self::set_number(s);
        let mut best: Option<(usize, u8, u64)> = None;
        for (at, b) in self.blocked.iter().enumerate() {
            let Block::Named(level) = b.block else {
                continue;
            };
            if !b.used || b.queue != queue || b.state != Wait::Waiting {
                continue;
            }
            if best.is_none_or(|(_, l, q)| level > l || (level == l && b.seq < q)) {
                best = Some((at, level, b.seq));
            }
        }
        best.map(|(at, ..)| at)
    }

    /// One unit of the named semaphore in slot `s` goes to the waiter that
    /// comes first, who is told, or to the value when none waits. Whether it
    /// went (`wakes` had no place: no).
    fn hand_unit(&mut self, s: usize, wakes: &mut Wakes) -> bool {
        match self.first_waiter(s) {
            Some(at) => {
                let b = &mut self.blocked[at];
                if !wakes.push((b.label, b.key)) {
                    return false;
                }
                b.state = Wait::Granted;
            }
            None => {
                let v = &mut self.sems[s].named_value;
                *v = (*v + 1).min(NSEM_VALUE_MAX);
            }
        }
        true
    }

    /// A unit that a granted waiter left: handed on now, or owed to a step.
    fn pass_on(&mut self, s: usize, wakes: &mut Wakes) {
        if !self.hand_unit(s, wakes) {
            self.owed[s] += 1;
        }
    }

    /// The named semaphore in slot `s` goes (unlinked and closed by all):
    /// its waiters, which only a close made under their feet can leave, are
    /// marked and told one in each step; none of them is picked again by a
    /// semaphore of the same slot.
    fn named_gone(&mut self, s: usize) {
        if self.counted == 0 {
            return;
        }
        let queue = Self::set_number(s);
        let mut any = false;
        for b in &mut self.blocked {
            if b.used && b.queue == queue && matches!(b.block, Block::Named(_)) {
                b.state = Wait::Gone;
                any = true;
            }
        }
        self.owed[s] = 0;
        if any {
            self.gone_sets |= 1 << s;
        }
    }

    /// One of the hand-overs and the tellings that calls left, if any.
    fn named_step(&mut self, wakes: &mut Wakes) -> bool {
        if let Some(s) = self.owed.iter().position(|&n| n != 0) {
            if self.hand_unit(s, wakes) {
                self.owed[s] -= 1;
            }
            return true;
        }
        if self.gone_sets != 0 {
            let s = self.gone_sets.trailing_zeros() as usize;
            let queue = Self::set_number(s);
            match self
                .blocked
                .iter_mut()
                .find(|b| b.used && b.queue == queue && b.state == Wait::Gone)
            {
                Some(b) => {
                    if wakes.push((b.label, b.key)) {
                        b.state = Wait::GoneTold;
                    }
                }
                None => self.gone_sets &= !(1 << s),
            }
            return true;
        }
        false
    }

    // ---- waits by address ----

    /// The waiters on `word` that wait for a wake, in the order they wake
    /// (the greater level first, the older first among equals): the places in
    /// `blocked` of the first `out.len()` of them; how many there are.
    fn addr_first(&self, word: Word, out: &mut [(u8, u64, usize)]) -> usize {
        let mut n = 0;
        for (at, b) in self.blocked.iter().enumerate() {
            let Block::Addr(level) = b.block else {
                continue;
            };
            if !b.used || b.state != Wait::Waiting || self.words[at] != word {
                continue;
            }
            let mut i = n;
            while i > 0 && (out[i - 1].0 < level || (out[i - 1].0 == level && out[i - 1].1 > b.seq))
            {
                i -= 1;
            }
            if i >= out.len() {
                continue;
            }
            let end = if n < out.len() {
                n += 1;
                n - 1
            } else {
                out.len() - 1
            };
            let mut j = end;
            while j > i {
                out[j] = out[j - 1];
                j -= 1;
            }
            out[i] = (level, b.seq, at);
        }
        n
    }

    /// `ADDR_WAKE`: wakes up to `count` waiters on `word`, no more than
    /// `proto_pipe::ipc::op::ADDR_WAKE_MAX` (each costs a notification, and a
    /// step stays under term B); how many.
    fn addr_wake(&mut self, word: Word, count: u64, wakes: &mut Wakes) -> u64 {
        let mut first = [(0u8, 0u64, 0usize); proto_pipe::ipc::op::ADDR_WAKE_MAX];
        let want = count.min(first.len() as u64) as usize;
        let found = self.addr_first(word, &mut first[..want]);
        let mut woken = 0;
        for &(.., at) in &first[..found] {
            let b = &mut self.blocked[at];
            if !wakes.push((b.label, b.key)) {
                break;
            }
            b.state = Wait::Granted;
            woken += 1;
        }
        woken
    }

    /// A wake that a waiter on `word` gave up goes to the next one: told
    /// now when `wakes` has the room, else by a step (Handed).
    fn hand_addr(&mut self, word: Word, wakes: Option<&mut Wakes>) {
        let mut first = [(0u8, 0u64, 0usize); 1];
        if self.addr_first(word, &mut first) == 0 {
            return;
        }
        let b = &mut self.blocked[first[0].2];
        if let Some(wakes) = wakes
            && wakes.push((b.label, b.key))
        {
            b.state = Wait::Granted;
        } else {
            b.state = Wait::Handed;
            self.addr_pending += 1;
        }
    }

    /// One of the waiters by address that a step is to tell, if any.
    fn addr_step(&mut self, wakes: &mut Wakes) -> bool {
        if self.orphans_len != 0 {
            self.orphans_len -= 1;
            let word = self.orphans[usize::from(self.orphans_len)];
            self.hand_addr(word, Some(wakes));
            return true;
        }
        if self.addr_pending == 0 {
            return false;
        }
        if let Some(b) = self
            .blocked
            .iter_mut()
            .find(|b| b.used && matches!(b.block, Block::Addr(_)) && b.state == Wait::Handed)
            && wakes.push((b.label, b.key))
        {
            b.state = Wait::Granted;
            self.addr_pending -= 1;
        }
        true
    }

    /// `ADDR_WAIT`: the start puts the waiter in the table; its take returns
    /// at once once a wake has come.
    /// A start needs the right the process service vouched for (`who.hold`);
    /// the level is cut to the ceiling of the caller's process. The take of
    /// a waiter that stands needs nothing new.
    fn addr_wait(
        &mut self,
        label: u64,
        key: Option<u64>,
        w: &[u64],
        who: Who,
    ) -> Result<Flow, u32> {
        let word = Word {
            kind: w[0],
            key: w[1],
            off: w[2],
        };
        if let Some(at) = key.and_then(Self::blocked_place) {
            let b = &mut self.blocked[at];
            if b.used
                && b.label == label
                && Some(b.key) == key
                && matches!(b.block, Block::Addr(_))
                && self.words[at] == word
                && matches!(b.state, Wait::Granted | Wait::Handed)
            {
                if b.state == Wait::Handed {
                    self.addr_pending -= 1;
                }
                b.state = Wait::Taken;
                return Ok(Flow::Done);
            }
        }
        if !who.hold {
            return Err(fail(EPERM));
        }
        self.start_word = word;
        Ok(Flow::Wait {
            queue: Self::set_number(0),
            block: Block::Addr(w[3].min(u64::from(who.ceiling)) as u8),
        })
    }

    /// Wakes the list of a queue or set when the object is gone or changed.
    fn wake(waiters: [Option<Waiter>; WAITERS], wakes: &mut Wakes) {
        wakes.add(waiters);
    }

    // ---- session ends ----

    /// The session `label` went: its adjustments, attachments and opens are
    /// to be let go of, one in each step. Whether a step is due.
    pub fn gone(&mut self, label: u64) -> bool {
        for u in &mut self.undo {
            if u.used && !u.dying && u.label == label {
                u.dying = true;
                self.dying += 1;
            }
        }
        for h in &mut self.holds {
            if h.used && !h.dying && h.label == label {
                h.dying = true;
                self.dying += 1;
            }
        }
        self.due()
    }

    pub fn due(&self) -> bool {
        self.dying != 0
            || self.gone_sets != 0
            || self.addr_pending != 0
            || self.orphans_len != 0
            || self.owed.iter().any(|&n| n != 0)
    }

    /// One adjustment or hold of a session that went is let go of. Whether
    /// another step is due.
    pub fn step(&mut self, wakes: &mut Wakes) -> bool {
        if self.named_step(wakes) || self.addr_step(wakes) {
        } else if let Some(at) = self.undo.iter().position(|u| u.used && u.dying) {
            let u = self.undo[at];
            self.undo[at] = UNDO_FREE;
            self.dying -= 1;
            let s = usize::from(u.set);
            let set = &mut self.sems[s];
            if set.live && set.era == u.era {
                let v = i64::from(set.vals[usize::from(u.num)]) + i64::from(u.adj);
                set.vals[usize::from(u.num)] = v.clamp(0, i64::from(SEM_VALUE_MAX)) as u16;
                Self::wake(set.waiters.waiters, wakes);
            }
        } else if let Some(at) = self.holds.iter().position(|h| h.used && h.dying) {
            let h = self.holds[at];
            self.holds[at] = HOLD_FREE;
            self.dying -= 1;
            let o = usize::from(h.obj);
            if h.sem {
                let set = &mut self.sems[o];
                if set.live && set.era == h.era {
                    set.opens = set.opens.saturating_sub(h.count);
                    if set.unlinked && set.opens == 0 {
                        let era = set.era;
                        *set = SemSet::FREE;
                        set.era = era;
                        self.named_gone(o);
                    }
                }
            } else {
                let seg = &mut self.segs[o];
                if seg.live && seg.era == h.era {
                    seg.nattch = seg.nattch.saturating_sub(h.count);
                    if seg.removed && seg.nattch == 0 {
                        let (era, serial) = (seg.era, seg.serial);
                        *seg = Seg::FREE;
                        seg.era = era;
                        self.job_remove(o, serial);
                    }
                }
            }
        }
        self.due()
    }

    /// The holds of `parent` the child `child` gets at fork (shared segments
    /// stay attached, named semaphores stay open); whether there is room.
    pub fn inherit_room(&self, parent: u64) -> bool {
        let need = self
            .holds
            .iter()
            .filter(|h| h.used && !h.dying && h.label == parent)
            .count();
        self.holds.iter().filter(|h| !h.used).count() >= need
    }

    pub fn inherit(&mut self, parent: u64, child: u64) {
        for i in 0..HOLD_MAX {
            let h = self.holds[i];
            if !h.used || h.dying || h.label != parent {
                continue;
            }
            let Some(at) = self.holds.iter().position(|x| !x.used) else {
                return;
            };
            self.holds[at] = Hold { label: child, ..h };
            let o = usize::from(h.obj);
            if h.sem {
                self.sems[o].opens += h.count;
            } else {
                self.segs[o].nattch += h.count;
            }
        }
    }

    /// The image of the session `label` was replaced (exec): its segments are
    /// detached and its named semaphores closed, one in each step. Whether a
    /// step is due.
    pub fn exec(&mut self, label: u64) -> bool {
        for h in &mut self.holds {
            if h.used && !h.dying && h.label == label {
                h.dying = true;
                self.dying += 1;
            }
        }
        self.dying != 0
    }

    // ---- XSI message queues ----

    fn msg_get(&mut self, root: u64, w: &[u64], c: &Cred) -> Result<u64, u32> {
        let key = w[0] as u32 as i32;
        let flags = w[1];
        if key != 0
            && let Some(q) = self
                .queues
                .iter()
                .position(|q| q.live && !q.mq && q.perm.key == key)
        {
            if flags & IPC_CREAT != 0 && flags & IPC_EXCL != 0 {
                return Err(fail(EEXIST));
            }
            if !self.queues[q]
                .perm
                .allows(c, flags & 0o400 != 0, flags & 0o200 != 0)
            {
                return Err(fail(EACCES));
            }
            return Ok(id_of(q, self.queues[q].era));
        }
        if key != 0 && flags & IPC_CREAT == 0 {
            return Err(fail(ENOENT));
        }
        let q = self.queue_alloc(false, root)?;
        let queue = &mut self.queues[q];
        queue.perm = Perm::new(key, c, flags);
        queue.qbytes = QBYTES_DEFAULT;
        queue.maxmsg = QUEUE_MSGS as u16;
        queue.ctime = c.now;
        Ok(id_of(q, queue.era))
    }

    fn msg_snd(
        &mut self,
        w: &[u64],
        c: &Cred,
        bytes: &[u8],
        retry: bool,
        wakes: &mut Wakes,
    ) -> Result<Flow, u32> {
        let q = self.msg_queue(w[0], retry)?;
        let tag = w[1] as i64;
        if tag < 1 || bytes.len() > TEXT_MAX {
            return Err(fail(EINVAL));
        }
        let queue = &self.queues[q];
        if !queue.perm.allows(c, false, true) {
            return Err(fail(EACCES));
        }
        if bytes.len() as u32 > queue.qbytes {
            return Err(fail(EINVAL));
        }
        let queue_full = queue.bytes + bytes.len() as u32 > queue.qbytes
            || usize::from(queue.count) >= QUEUE_MSGS;
        if queue_full || self.pool_full(q) {
            if w[2] != 0 {
                return Err(fail(EAGAIN));
            }
            // The queue's own room comes with a receive, the pool's with any.
            return Ok(Flow::Wait {
                queue: if queue_full {
                    Self::queue_number(q)
                } else {
                    Self::pool_number()
                },
                block: Block::Plain,
            });
        }
        self.enqueue(q, tag, bytes, false);
        let queue = &mut self.queues[q];
        queue.lspid = c.pid;
        queue.stime = c.now;
        Self::wake(queue.waiters.waiters, wakes);
        Ok(Flow::Done)
    }

    fn msg_rcv(
        &mut self,
        w: &[u64],
        c: &Cred,
        out: &mut Out,
        retry: bool,
        wakes: &mut Wakes,
    ) -> Result<Flow, u32> {
        let q = self.msg_queue(w[0], retry)?;
        let max = w[1] as usize;
        let want = w[2] as i64;
        let flags = w[3];
        if !self.queues[q].perm.allows(c, true, false) {
            return Err(fail(EACCES));
        }
        // The message: by the type asked.
        let mut found = (NIL, NIL);
        let mut before = NIL;
        let mut at = self.queues[q].head;
        while at != NIL {
            let m = &self.msgs[usize::from(at)];
            let hit = if want == 0 {
                true
            } else if want > 0 {
                if flags & MSG_EXCEPT != 0 {
                    m.tag != want
                } else {
                    m.tag == want
                }
            } else {
                m.tag <= -want
            };
            if hit {
                let better =
                    found.1 == NIL || (want < 0 && m.tag < self.msgs[usize::from(found.1)].tag);
                if better {
                    found = (before, at);
                }
                if want >= 0 {
                    break;
                }
            }
            before = at;
            at = m.next;
        }
        if found.1 == NIL {
            if flags & IPC_NOWAIT != 0 {
                return Err(fail(ENOMSG));
            }
            return Ok(Flow::Wait {
                queue: Self::queue_number(q),
                block: Block::Plain,
            });
        }
        let m = self.msgs[usize::from(found.1)];
        let len = usize::from(m.len);
        if len > max && flags & MSG_NOERROR == 0 {
            return Err(fail(E2BIG));
        }
        let give = len.min(max);
        out.word(m.tag as u64);
        out.word(len as u64);
        out.bytes[..give].copy_from_slice(&m.data[..give]);
        out.len = give;
        self.unlink(q, found.0, found.1);
        let queue = &mut self.queues[q];
        queue.lrpid = c.pid;
        queue.rtime = c.now;
        Self::wake(queue.waiters.waiters, wakes);
        self.wake_pool(wakes);
        Ok(Flow::Done)
    }

    fn msg_ctl(
        &mut self,
        w: &[u64],
        c: &Cred,
        out: &mut Out,
        wakes: &mut Wakes,
    ) -> Result<(), u32> {
        let q = self.msg_queue(w[0], false)?;
        match w[1] {
            IPC_STAT => {
                let queue = &self.queues[q];
                if !queue.perm.allows(c, true, false) {
                    return Err(fail(EACCES));
                }
                queue.perm.put(out, queue.era);
                for v in [
                    queue.stime as u64,
                    queue.rtime as u64,
                    queue.ctime as u64,
                    u64::from(queue.bytes),
                    u64::from(queue.count),
                    u64::from(queue.qbytes),
                    u64::from(queue.lspid),
                    u64::from(queue.lrpid),
                ] {
                    out.word(v);
                }
                Ok(())
            }
            IPC_SET => {
                let queue = &mut self.queues[q];
                if !queue.perm.owns(c) {
                    return Err(fail(EPERM));
                }
                let qbytes = w[5] as u32;
                if qbytes > queue.qbytes.max(QBYTES_MAX) || qbytes == 0 {
                    return Err(fail(EPERM));
                }
                queue.perm.uid = w[2] as u32;
                queue.perm.gid = w[3] as u32;
                queue.perm.mode = (w[4] & 0o777) as u16;
                queue.qbytes = qbytes;
                queue.ctime = c.now;
                Self::wake(queue.waiters.waiters, wakes);
                Ok(())
            }
            IPC_RMID => {
                if !self.queues[q].perm.owns(c) {
                    return Err(fail(EPERM));
                }
                let waiters = self.queue_free(q);
                Self::wake(waiters, wakes);
                self.wake_pool(wakes);
                Ok(())
            }
            _ => Err(fail(EINVAL)),
        }
    }

    // ---- semaphore sets ----

    fn set_alloc(&mut self, root: u64) -> Result<usize, u32> {
        if self
            .sems
            .iter()
            .filter(|s| s.live && s.root == root)
            .count()
            >= ROOT_OBJECTS
        {
            return Err(fail(ENOSPC));
        }
        let s = self.sems.iter().position(|s| !s.live).ok_or(fail(ENOSPC))?;
        let era = self.sems[s].era.wrapping_add(1);
        self.sems[s] = SemSet {
            live: true,
            era,
            root,
            ..SemSet::FREE
        };
        Ok(s)
    }

    fn sem_get(&mut self, root: u64, w: &[u64], c: &Cred) -> Result<u64, u32> {
        let key = w[0] as u32 as i32;
        let nsems = w[1] as usize;
        let flags = w[2];
        if key != 0
            && let Some(s) = self
                .sems
                .iter()
                .position(|s| s.live && !s.named && s.perm.key == key)
        {
            if flags & IPC_CREAT != 0 && flags & IPC_EXCL != 0 {
                return Err(fail(EEXIST));
            }
            if nsems > usize::from(self.sems[s].nsems) {
                return Err(fail(EINVAL));
            }
            if !self.sems[s]
                .perm
                .allows(c, flags & 0o400 != 0, flags & 0o200 != 0)
            {
                return Err(fail(EACCES));
            }
            return Ok(id_of(s, self.sems[s].era));
        }
        if key != 0 && flags & IPC_CREAT == 0 {
            return Err(fail(ENOENT));
        }
        if nsems == 0 || nsems > SEMS_MAX {
            return Err(fail(EINVAL));
        }
        let s = self.set_alloc(root)?;
        let set = &mut self.sems[s];
        set.perm = Perm::new(key, c, flags);
        set.nsems = nsems as u8;
        set.ctime = c.now;
        Ok(id_of(s, set.era))
    }

    fn sem_op(
        &mut self,
        label: u64,
        w: &[u64],
        c: &Cred,
        retry_key: Option<u64>,
        wakes: &mut Wakes,
    ) -> Result<Flow, u32> {
        let retry = retry_key.is_some();
        let s = self.sem_set(w[0], retry)?;
        let count = w[1] as usize;
        if count == 0 || count > SEMOPS_MAX || w.len() < 2 + Cred::WORDS + 3 * count {
            return Err(fail(E2BIG));
        }
        let mut ops = [(0usize, 0i64, 0i64); SEMOPS_MAX];
        let mut alters = false;
        for (i, op) in ops[..count].iter_mut().enumerate() {
            let at = 2 + Cred::WORDS + 3 * i;
            let num = w[at] as usize;
            if num >= usize::from(self.sems[s].nsems) {
                return Err(fail(EFBIG));
            }
            *op = (
                num,
                i64::from(w[at + 1] as i16),
                i64::from(w[at + 2] as i16),
            );
            alters |= op.1 != 0;
        }
        if !self.sems[s].perm.allows(c, !alters, alters) {
            return Err(fail(EACCES));
        }
        let mut vals = self.sems[s].vals;
        match Self::sem_try(&mut vals, &ops[..count]) {
            Ok(()) => {}
            Err(Try::Block(num, zero)) => {
                return Ok(Flow::Wait {
                    queue: Self::set_number(s),
                    block: Block::Sem(num as u8, zero),
                });
            }
            Err(Try::Again) => return Err(fail(EAGAIN)),
            Err(Try::Range) => return Err(fail(ERANGE)),
        }
        // Applied: the adjustments of SEM_UNDO first, so that a full table
        // leaves the set as it was.
        let era = self.sems[s].era;
        let undo_before = self.undo;
        for &(num, delta, flags) in &ops[..count] {
            if flags & SEM_UNDO != 0
                && delta != 0
                && let Err(e) = self.undo_add(label, s, era, num, -(delta as i32))
            {
                self.undo = undo_before;
                return Err(e);
            }
        }
        let set = &mut self.sems[s];
        set.vals = vals;
        for &(num, delta, _) in &ops[..count] {
            let _ = delta;
            set.pids[num] = c.pid;
        }
        set.otime = c.now;
        Self::wake(set.waiters.waiters, wakes);
        Ok(Flow::Done)
    }

    fn sem_ctl(
        &mut self,
        w: &[u64],
        c: &Cred,
        bytes: &[u8],
        out: &mut Out,
        wakes: &mut Wakes,
    ) -> Result<(), u32> {
        let s = self.sem_set(w[0], false)?;
        let num = w[1] as usize;
        let cmd = w[2];
        let arg = w[3];
        let nsems = usize::from(self.sems[s].nsems);
        match cmd {
            IPC_RMID => {
                if !self.sems[s].perm.owns(c) {
                    return Err(fail(EPERM));
                }
                let set = &mut self.sems[s];
                let waiters = set.waiters.waiters;
                let era = set.era;
                *set = SemSet::FREE;
                set.era = era;
                for u in &mut self.undo {
                    if u.used && usize::from(u.set) == s && u.era == era {
                        *u = UNDO_FREE;
                    }
                }
                for h in &mut self.holds {
                    if h.used && h.sem && usize::from(h.obj) == s && h.era == era {
                        *h = HOLD_FREE;
                    }
                }
                Self::wake(waiters, wakes);
                Ok(())
            }
            IPC_SET => {
                let set = &mut self.sems[s];
                if !set.perm.owns(c) {
                    return Err(fail(EPERM));
                }
                if w.len() < 4 + Cred::WORDS + 3 {
                    return Err(fail(EINVAL));
                }
                set.perm.uid = w[4 + Cred::WORDS] as u32;
                set.perm.gid = w[5 + Cred::WORDS] as u32;
                set.perm.mode = (w[6 + Cred::WORDS] & 0o777) as u16;
                set.ctime = c.now;
                Ok(())
            }
            IPC_STAT => {
                let set = &self.sems[s];
                if !set.perm.allows(c, true, false) {
                    return Err(fail(EACCES));
                }
                set.perm.put(out, set.era);
                out.word(set.otime as u64);
                out.word(set.ctime as u64);
                out.word(u64::from(set.nsems));
                Ok(())
            }
            GETVAL | GETPID | GETNCNT | GETZCNT | SETVAL => {
                if num >= nsems {
                    return Err(fail(EINVAL));
                }
                let set = &mut self.sems[s];
                if !set.perm.allows(c, cmd != SETVAL, cmd == SETVAL) {
                    return Err(fail(EACCES));
                }
                match cmd {
                    GETVAL => out.word(u64::from(set.vals[num])),
                    GETPID => out.word(u64::from(set.pids[num])),
                    GETNCNT => {
                        let n = self.semwait_count(s, num, false);
                        out.word(n);
                    }
                    GETZCNT => {
                        let n = self.semwait_count(s, num, true);
                        out.word(n);
                    }
                    _ => {
                        if arg > u64::from(SEM_VALUE_MAX) {
                            return Err(fail(ERANGE));
                        }
                        set.vals[num] = arg as u16;
                        set.ctime = c.now;
                        for u in &mut self.undo {
                            if u.used
                                && !u.dying
                                && usize::from(u.set) == s
                                && u.era == set.era
                                && usize::from(u.num) == num
                            {
                                *u = UNDO_FREE;
                            }
                        }
                        Self::wake(set.waiters.waiters, wakes);
                    }
                }
                Ok(())
            }
            GETALL => {
                let set = &self.sems[s];
                if !set.perm.allows(c, true, false) {
                    return Err(fail(EACCES));
                }
                for i in 0..nsems {
                    out.bytes[2 * i..2 * i + 2].copy_from_slice(&set.vals[i].to_le_bytes());
                }
                out.len = 2 * nsems;
                Ok(())
            }
            SETALL => {
                if bytes.len() != 2 * nsems {
                    return Err(fail(EINVAL));
                }
                let mut vals = [0u16; SEMS_MAX];
                for i in 0..nsems {
                    let v = u16::from_le_bytes([bytes[2 * i], bytes[2 * i + 1]]);
                    if u32::from(v) > SEM_VALUE_MAX {
                        return Err(fail(ERANGE));
                    }
                    vals[i] = v;
                }
                let set = &mut self.sems[s];
                if !set.perm.allows(c, false, true) {
                    return Err(fail(EACCES));
                }
                set.vals = vals;
                set.ctime = c.now;
                for u in &mut self.undo {
                    if u.used && !u.dying && usize::from(u.set) == s && u.era == set.era {
                        *u = UNDO_FREE;
                    }
                }
                Self::wake(set.waiters.waiters, wakes);
                Ok(())
            }
            _ => Err(fail(EINVAL)),
        }
    }

    // ---- shared memory segments ----

    fn shm_get(&mut self, root: u64, w: &[u64], c: &Cred, out: &mut Out) -> Result<(), u32> {
        let key = w[0] as u32 as i32;
        let size = w[1];
        let flags = w[2];
        if key != 0
            && let Some(g) = self
                .segs
                .iter()
                .position(|g| g.live && !g.removed && g.perm.key == key)
        {
            if flags & IPC_CREAT != 0 && flags & IPC_EXCL != 0 {
                return Err(fail(EEXIST));
            }
            if size > self.segs[g].size {
                return Err(fail(EINVAL));
            }
            if !self.segs[g]
                .perm
                .allows(c, flags & 0o400 != 0, flags & 0o200 != 0)
            {
                return Err(fail(EACCES));
            }
            out.word(id_of(g, self.segs[g].era));
            out.word(self.segs[g].serial);
            out.word(0);
            out.word(0);
            return Ok(());
        }
        if key != 0 && flags & IPC_CREAT == 0 {
            return Err(fail(ENOENT));
        }
        if size == 0 || size > SHM_MAX {
            return Err(fail(EINVAL));
        }
        if self
            .segs
            .iter()
            .filter(|g| g.live && g.root == root)
            .count()
            >= ROOT_OBJECTS
        {
            return Err(fail(ENOSPC));
        }
        // The name of the file of the pages is the creator's random number:
        // nobody else knows it before the file is there.
        let nonce = w[3];
        if nonce == 0 {
            return Err(fail(EINVAL));
        }
        if self.segs.iter().any(|g| g.live && g.serial == nonce) {
            return Err(fail(EEXIST));
        }
        let g = (0..SEGS)
            .find(|&g| !self.segs[g].live && self.busy_segs & 1 << g == 0)
            .ok_or(fail(ENOSPC))?;
        let era = self.segs[g].era.wrapping_add(1);
        self.segs[g] = Seg {
            live: true,
            era,
            perm: Perm::new(key, c, flags),
            size,
            serial: nonce,
            cpid: c.pid,
            ctime: c.now,
            root,
            ..Seg::FREE
        };
        out.word(id_of(g, era));
        out.word(nonce);
        out.word(1);
        out.word(0);
        Ok(())
    }

    fn shm_at(&mut self, label: u64, w: &[u64], c: &Cred, out: &mut Out) -> Result<(), u32> {
        let g = self.segment(w[0])?;
        let seg = &self.segs[g];
        if seg.removed {
            return Err(fail(EIDRM));
        }
        if !seg.perm.allows(c, true, w[1] & SHM_RDONLY == 0) {
            return Err(fail(EACCES));
        }
        let era = seg.era;
        self.hold_add(label, false, g, era)?;
        let seg = &mut self.segs[g];
        seg.nattch += 1;
        seg.atime = c.now;
        seg.lpid = c.pid;
        out.word(seg.serial);
        out.word(seg.size);
        out.word(u64::from(seg.perm.uid));
        out.word(u64::from(seg.perm.cuid));
        out.word(0);
        Ok(())
    }

    fn shm_dt(&mut self, label: u64, w: &[u64], c: &Cred, out: &mut Out) -> Result<(), u32> {
        let g = self.segment(w[0])?;
        let era = self.segs[g].era;
        let counted = self.hold_drop(label, false, g, era);
        let seg = &mut self.segs[g];
        if counted {
            seg.nattch = seg.nattch.saturating_sub(1);
            seg.dtime = c.now;
            seg.lpid = c.pid;
        }
        if seg.removed && seg.nattch == 0 {
            let serial = seg.serial;
            out.word(1);
            // The file is the file service's to remove (a job): the library
            // is given no number to remove.
            out.word(0);
            *seg = Seg::FREE;
            seg.era = era;
            self.job_remove(g, serial);
        } else {
            out.word(0);
            out.word(seg.serial);
        }
        out.word(0);
        Ok(())
    }

    fn shm_ctl(&mut self, w: &[u64], c: &Cred, out: &mut Out) -> Result<(), u32> {
        let g = self.segment(w[0])?;
        match w[1] {
            IPC_STAT => {
                let seg = &self.segs[g];
                if !seg.perm.allows(c, true, false) {
                    return Err(fail(EACCES));
                }
                seg.perm.put(out, seg.era);
                for v in [
                    seg.size,
                    seg.atime as u64,
                    seg.dtime as u64,
                    seg.ctime as u64,
                    u64::from(seg.cpid),
                    u64::from(seg.lpid),
                    u64::from(seg.nattch),
                    seg.serial,
                ] {
                    out.word(v);
                }
                out.word(0);
                Ok(())
            }
            IPC_SET => {
                let seg = &mut self.segs[g];
                if !seg.perm.owns(c) {
                    return Err(fail(EPERM));
                }
                seg.perm.uid = w[5] as u32;
                seg.perm.gid = w[6] as u32;
                seg.perm.mode = (w[7] & 0o777) as u16;
                seg.ctime = c.now;
                let (serial, uid, gid, mode) = (
                    seg.serial,
                    seg.perm.uid,
                    seg.perm.gid,
                    u32::from(seg.perm.mode),
                );
                out.word(0);
                out.word(serial);
                self.job_own(serial, uid, gid, mode);
                out.word(0);
                Ok(())
            }
            IPC_RMID => {
                let seg = &mut self.segs[g];
                if !seg.perm.owns(c) {
                    return Err(fail(EPERM));
                }
                if seg.nattch == 0 {
                    let (serial, era) = (seg.serial, seg.era);
                    *seg = Seg::FREE;
                    seg.era = era;
                    out.word(1);
                    out.word(0);
                    self.job_remove(g, serial);
                } else {
                    // The key goes now; the segment goes with its last detach.
                    seg.removed = true;
                    seg.perm.key = 0;
                    out.word(0);
                    out.word(seg.serial);
                }
                out.word(0);
                Ok(())
            }
            _ => Err(fail(EINVAL)),
        }
    }

    // ---- named semaphores ----

    fn nsem_open(
        &mut self,
        label: u64,
        root: u64,
        w: &[u64],
        c: &Cred,
        name: &[u8],
    ) -> Result<u64, u32> {
        let oflag = w[0];
        if name.is_empty() || name.len() > NAME_MAX {
            return Err(fail(if name.is_empty() { EINVAL } else { 36 }));
        }
        let found = self.sems.iter().position(|s| {
            s.live && s.named && !s.unlinked && &s.name[..usize::from(s.name_len)] == name
        });
        let s = match found {
            Some(s) => {
                if oflag & O_CREAT != 0 && oflag & O_EXCL != 0 {
                    return Err(fail(EEXIST));
                }
                if !self.sems[s].perm.allows(c, true, true) {
                    return Err(fail(EACCES));
                }
                s
            }
            None => {
                if oflag & O_CREAT == 0 {
                    return Err(fail(ENOENT));
                }
                if w[2] > u64::from(NSEM_VALUE_MAX) {
                    return Err(fail(EINVAL));
                }
                let s = self.set_alloc(root)?;
                let set = &mut self.sems[s];
                set.named = true;
                set.perm = Perm::new(0, c, w[1]);
                set.name[..name.len()].copy_from_slice(name);
                set.name_len = name.len() as u8;
                set.nsems = 1;
                set.named_value = w[2] as u32;
                set.ctime = c.now;
                s
            }
        };
        let era = self.sems[s].era;
        if let Err(e) = self.hold_add(label, true, s, era) {
            if found.is_none() {
                self.sems[s] = SemSet {
                    era,
                    ..SemSet::FREE
                };
            }
            return Err(e);
        }
        self.sems[s].opens += 1;
        Ok(id_of(s, era))
    }

    fn nsem_unlink(&mut self, name: &[u8], c: &Cred) -> Result<(), u32> {
        let s = self
            .sems
            .iter()
            .position(|s| {
                s.live && s.named && !s.unlinked && &s.name[..usize::from(s.name_len)] == name
            })
            .ok_or(fail(ENOENT))?;
        let set = &mut self.sems[s];
        if !set.perm.owns(c) {
            return Err(fail(EACCES));
        }
        set.unlinked = true;
        if set.opens == 0 {
            let era = set.era;
            *set = SemSet::FREE;
            set.era = era;
            self.named_gone(s);
        }
        Ok(())
    }

    fn nsem_close(&mut self, label: u64, w: &[u64]) -> Result<(), u32> {
        let s = self.sem_set(w[0], false)?;
        let era = self.sems[s].era;
        if self.hold_drop(label, true, s, era) {
            let set = &mut self.sems[s];
            set.opens = set.opens.saturating_sub(1);
            if set.unlinked && set.opens == 0 {
                *set = SemSet {
                    era,
                    ..SemSet::FREE
                };
                self.named_gone(s);
            }
        }
        Ok(())
    }

    /// `sem_wait` (`w[1]` 0) and `sem_trywait`. A semaphore with a positive
    /// value has no waiter (a post gives its unit to the first waiter, and the
    /// value stays), so a caller that finds a value takes it; a waiter that
    /// was given the unit takes it by its next take, and the value is not
    /// touched.
    fn nsem_wait(
        &mut self,
        label: u64,
        key: Option<u64>,
        w: &[u64],
        c: &Cred,
        retry: bool,
        ceiling: u8,
    ) -> Result<Flow, u32> {
        let s = self.sem_set(w[0], retry)?;
        if !self.sems[s].named {
            return Err(fail(EINVAL));
        }
        self.nsem_held(label, s)?;
        if let Some(at) = key.and_then(Self::blocked_place) {
            let b = &mut self.blocked[at];
            if b.used
                && b.label == label
                && Some(b.key) == key
                && b.queue == Self::set_number(s)
                && b.state == Wait::Granted
            {
                b.state = Wait::Taken;
                self.sems[s].pids[0] = c.pid;
                return Ok(Flow::Done);
            }
        }
        let set = &mut self.sems[s];
        if set.named_value > 0 {
            set.named_value -= 1;
            set.pids[0] = c.pid;
            return Ok(Flow::Done);
        }
        if w[1] != 0 {
            return Err(fail(EAGAIN));
        }
        // The level of the waiter follows the credentials, when the layer
        // sent one (a request without it waits at the level 0).
        let level = w
            .get(2 + Cred::WORDS)
            .copied()
            .unwrap_or(0)
            .min(u64::from(ceiling)) as u8;
        Ok(Flow::Wait {
            queue: Self::set_number(s),
            block: Block::Named(level),
        })
    }

    /// The session `label` has opened the named semaphore in `s` (and not
    /// closed it): a wait or a post of anyone else is EPERM.
    fn nsem_held(&mut self, label: u64, s: usize) -> Result<(), u32> {
        let era = self.sems[s].era;
        self.hold_find(label, true, s, era)
            .map(|_| ())
            .ok_or(fail(EPERM))
    }

    fn nsem_post(&mut self, label: u64, w: &[u64], c: &Cred, wakes: &mut Wakes) -> Result<(), u32> {
        let s = self.sem_set(w[0], false)?;
        if !self.sems[s].named {
            return Err(fail(EINVAL));
        }
        self.nsem_held(label, s)?;
        let set = &mut self.sems[s];
        if set.named_value >= NSEM_VALUE_MAX {
            return Err(fail(EOVERFLOW));
        }
        set.pids[0] = c.pid;
        self.pass_on(s, wakes);
        Ok(())
    }

    // ---- POSIX message queues ----

    fn name_ok(name: &[u8]) -> Result<&[u8], u32> {
        // "/name": one slash first, no other.
        if name.len() < 2 || name[0] != b'/' || name[1..].contains(&b'/') {
            return Err(fail(EINVAL));
        }
        if name.len() > NAME_MAX {
            return Err(fail(36));
        }
        Ok(&name[1..])
    }

    /// The live queue `queue` (slot, era) a description names.
    fn mq_queue(&self, queue: (u8, u32)) -> Result<usize, u32> {
        let q = usize::from(queue.0);
        match self.queues.get(q) {
            Some(x) if x.live && x.mq && x.era == queue.1 => Ok(q),
            _ => Err(fail(EBADF)),
        }
    }
}

impl Pipes {
    /// The wait queue `queue` of an IPC object, from the numbers after the
    /// sockets'.
    pub(super) fn ipc_queue(&mut self, queue: u32) -> Result<&mut End, u32> {
        self.ipc.queue_waiters(queue)
    }

    /// An open message queue's last description closed.
    pub(super) fn mq_closed(&mut self, slot: usize, queue: (u8, u32), wakes: &mut Wakes) {
        let Ok(q) = self.ipc.mq_queue(queue) else {
            return;
        };
        let x = &mut self.ipc.queues[q];
        x.opens = x.opens.saturating_sub(1);
        if x.notify.is_of(slot) {
            x.notify = Notify::None;
        }
        for f in &mut x.fired {
            if usize::from(f.0) == slot {
                *f = (0, 0);
            }
        }
        if x.unlinked && x.opens == 0 {
            let waiters = self.ipc.queue_free(q);
            Ipc::wake(waiters, wakes);
            self.ipc.wake_pool(wakes);
        } else {
            Ipc::wake(x.waiters.waiters, wakes);
        }
    }

    /// A call of the IPC methods. `label` is the session's, `root` its
    /// root; `held` its descriptions (an open adds one).
    #[allow(clippy::too_many_arguments)]
    pub fn ipc_call(
        &mut self,
        held: &mut Held,
        label: u64,
        root: u64,
        call: &Call<'_>,
        who: Who,
        out: &mut Out,
        wakes: &mut Wakes,
    ) -> Result<Flow, u32> {
        let w = call.words();
        let retry = call.key.is_some();
        // The words every operation needs, and the credentials where the
        // operation has them.
        let need = |n: usize| -> Result<(), u32> {
            if w.len() < n {
                Err(fail(EINVAL))
            } else {
                Ok(())
            }
        };
        let cred = |at: usize| -> Result<Cred, u32> {
            if w.len() < at + Cred::WORDS {
                Err(fail(EINVAL))
            } else {
                Ok(Cred::of(who, &w[at..at + Cred::WORDS]))
            }
        };
        match call.op {
            op::MQ_OPEN => {
                need(5 + Cred::WORDS)?;
                let c = cred(5)?;
                self.mq_open(held, label, root, w, &c, call.bytes, out)?;
                Ok(Flow::Done)
            }
            op::MQ_UNLINK => {
                need(Cred::WORDS)?;
                let c = cred(0)?;
                let name = Ipc::name_ok(call.bytes)?;
                let q = self
                    .ipc
                    .queues
                    .iter()
                    .position(|q| q.has_name(name))
                    .ok_or(fail(ENOENT))?;
                let x = &mut self.ipc.queues[q];
                // The name is the owner's to take away (EACCES otherwise).
                if !x.perm.owns(&c) {
                    return Err(fail(EACCES));
                }
                x.unlinked = true;
                if x.opens == 0 {
                    let waiters = self.ipc.queue_free(q);
                    Ipc::wake(waiters, wakes);
                    self.ipc.wake_pool(wakes);
                }
                Ok(Flow::Done)
            }
            op::MQ_SEND => {
                need(3 + Cred::WORDS)?;
                let c = cred(3)?;
                self.mq_send(held, w, &c, call.bytes, out, wakes)
            }
            op::MQ_RECV => {
                need(2 + Cred::WORDS)?;
                let c = cred(2)?;
                self.mq_receive(held, w, &c, out, wakes)
            }
            op::MQ_GETATTR | op::MQ_SETATTR => {
                need(if call.op == op::MQ_SETATTR { 2 } else { 1 })?;
                let (i, queue, _, nonblock) =
                    self.mq_slot(held, Endpoint::socket(slot_of(w[0])))?;
                let q = self.ipc.mq_queue(queue)?;
                let x = &self.ipc.queues[q];
                out.word(if nonblock { O_NONBLOCK } else { 0 });
                out.word(u64::from(x.maxmsg));
                out.word(u64::from(x.msgsize));
                out.word(u64::from(x.count));
                if call.op == op::MQ_SETATTR {
                    self.mq_set_nonblock(i, w[1] & O_NONBLOCK != 0);
                }
                Ok(Flow::Done)
            }
            op::MQ_NOTIFY => {
                need(2)?;
                let (i, queue, _, _) = self.mq_slot(held, Endpoint::socket(slot_of(w[0])))?;
                let q = self.ipc.mq_queue(queue)?;
                let x = &mut self.ipc.queues[q];
                if w[1] != 0 {
                    if x.notify != Notify::None {
                        return Err(fail(EBUSY));
                    }
                    self.ipc.registrations = self.ipc.registrations.wrapping_add(1).max(1);
                    let number = self.ipc.registrations;
                    self.ipc.queues[q].notify = Notify::Armed(i as u8, number);
                    out.word(u64::from(number));
                } else if x.notify.is_of(i) {
                    x.notify = Notify::None;
                    Ipc::wake(x.waiters.waiters, wakes);
                }
                Ok(Flow::Done)
            }
            op::MQ_NOTIFY_WAIT => {
                need(1)?;
                let (i, queue, _, _) = self.mq_slot(held, Endpoint::socket(slot_of(w[0])))?;
                let q = self.ipc.mq_queue(queue)?;
                // A program of an earlier series asks with no number and gets the
                // registration that stands.
                let asked = w
                    .get(1)
                    .copied()
                    .filter(|_| !cfg!(feature = "break-mq-notify-slot"));
                let same = |n: u32| asked.is_none_or(|a| a == u64::from(n));
                let x = &mut self.ipc.queues[q];
                if let Some(f) = x
                    .fired
                    .iter_mut()
                    .rfind(|f| f.1 != 0 && usize::from(f.0) == i && same(f.1))
                {
                    *f = (0, 0);
                    out.word(1);
                    return Ok(Flow::Done);
                }
                match x.notify {
                    Notify::Armed(d, n) if usize::from(d) == i && same(n) => Ok(Flow::Wait {
                        queue: Ipc::queue_number(q),
                        block: Block::Plain,
                    }),
                    _ => {
                        out.word(2);
                        Ok(Flow::Done)
                    }
                }
            }
            op::MSG_GET => {
                need(2 + Cred::WORDS)?;
                let c = cred(2)?;
                out.word(self.ipc.msg_get(root, w, &c)?);
                Ok(Flow::Done)
            }
            op::MSG_SND => {
                need(3 + Cred::WORDS)?;
                let c = cred(3)?;
                self.ipc.msg_snd(w, &c, call.bytes, retry, wakes)
            }
            op::MSG_RCV => {
                need(4 + Cred::WORDS)?;
                let c = cred(4)?;
                self.ipc.msg_rcv(w, &c, out, retry, wakes)
            }
            op::MSG_CTL => {
                need(2 + Cred::WORDS)?;
                let c = cred(2)?;
                // IPC_SET carries uid, gid, mode and qbytes after the credentials.
                let mut set = [0u64; 6];
                set[0] = w[0];
                set[1] = w[1];
                if w[1] == IPC_SET {
                    need(2 + Cred::WORDS + 4)?;
                    set[2..6].copy_from_slice(&w[2 + Cred::WORDS..2 + Cred::WORDS + 4]);
                }
                self.ipc.msg_ctl(&set, &c, out, wakes)?;
                Ok(Flow::Done)
            }
            op::SEM_GET => {
                need(3 + Cred::WORDS)?;
                let c = cred(3)?;
                out.word(self.ipc.sem_get(root, w, &c)?);
                Ok(Flow::Done)
            }
            op::SEM_OP => {
                need(2 + Cred::WORDS)?;
                let c = cred(2)?;
                self.ipc.sem_op(label, w, &c, call.key, wakes)
            }
            op::SEM_CTL => {
                need(4 + Cred::WORDS)?;
                let c = cred(4)?;
                self.ipc.sem_ctl(w, &c, call.bytes, out, wakes)?;
                Ok(Flow::Done)
            }
            op::SHM_GET => {
                need(4 + Cred::WORDS)?;
                let c = cred(4)?;
                self.ipc.shm_get(root, w, &c, out)?;
                Ok(Flow::Done)
            }
            op::SHM_AT => {
                need(2 + Cred::WORDS)?;
                let c = cred(2)?;
                self.ipc.shm_at(label, w, &c, out)?;
                Ok(Flow::Done)
            }
            op::SHM_DT => {
                need(1 + Cred::WORDS)?;
                let c = cred(1)?;
                self.ipc.shm_dt(label, w, &c, out)?;
                Ok(Flow::Done)
            }
            op::SHM_CTL => {
                need(2 + Cred::WORDS)?;
                let c = cred(2)?;
                let mut set = [0u64; 8];
                set[0] = w[0];
                set[1] = w[1];
                if w[1] == IPC_SET {
                    need(2 + Cred::WORDS + 3)?;
                    set[5..8].copy_from_slice(&w[2 + Cred::WORDS..2 + Cred::WORDS + 3]);
                }
                self.ipc.shm_ctl(&set, &c, out)?;
                Ok(Flow::Done)
            }
            op::NSEM_OPEN => {
                need(3 + Cred::WORDS)?;
                let c = cred(3)?;
                let name = Ipc::name_ok(call.bytes)?;
                out.word(self.ipc.nsem_open(label, root, w, &c, name)?);
                Ok(Flow::Done)
            }
            op::NSEM_UNLINK => {
                need(Cred::WORDS)?;
                let c = cred(0)?;
                let name = Ipc::name_ok(call.bytes)?;
                self.ipc.nsem_unlink(name, &c)?;
                Ok(Flow::Done)
            }
            op::NSEM_CLOSE => {
                need(1)?;
                self.ipc.nsem_close(label, w)?;
                Ok(Flow::Done)
            }
            op::NSEM_WAIT => {
                need(2 + Cred::WORDS)?;
                let c = cred(2)?;
                self.ipc
                    .nsem_wait(label, call.key, w, &c, retry, who.ceiling)
            }
            op::NSEM_POST => {
                need(1 + Cred::WORDS)?;
                let c = cred(1)?;
                self.ipc.nsem_post(label, w, &c, wakes)?;
                Ok(Flow::Done)
            }
            op::ADDR_WAIT => {
                need(4)?;
                self.ipc.addr_wait(label, call.key, w, who)
            }
            op::ADDR_WAKE => {
                need(4)?;
                // The wake of a word is the right of a process that holds
                // its object for writing.
                if !who.hold {
                    return Err(fail(EPERM));
                }
                let word = Word {
                    kind: w[0],
                    key: w[1],
                    off: w[2],
                };
                out.word(self.ipc.addr_wake(word, w[3], wakes));
                Ok(Flow::Done)
            }
            op::NSEM_VALUE => {
                need(1)?;
                let s = self.ipc.sem_set(w[0], false)?;
                // The value of a named semaphore is its openers' to read.
                if self.ipc.sems[s].named {
                    self.ipc.nsem_held(label, s)?;
                }
                out.word(u64::from(self.ipc.sems[s].named_value));
                Ok(Flow::Done)
            }
            _ => Err(fail(EINVAL)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn mq_open(
        &mut self,
        held: &mut Held,
        label: u64,
        root: u64,
        w: &[u64],
        c: &Cred,
        name: &[u8],
        out: &mut Out,
    ) -> Result<(), u32> {
        let name = Ipc::name_ok(name)?;
        let oflag = w[0];
        let access = (oflag & O_ACCMODE) as u32;
        if access == 3 {
            return Err(fail(EINVAL));
        }
        let (read, write) = (access != 1, access != 0);
        let existing = self.ipc.queues.iter().position(|q| q.has_name(name));
        let (q, created) = match existing {
            Some(q) => {
                if oflag & O_CREAT != 0 && oflag & O_EXCL != 0 {
                    return Err(fail(EEXIST));
                }
                if !self.ipc.queues[q].perm.allows(c, read, write) {
                    return Err(fail(EACCES));
                }
                (q, false)
            }
            None => {
                if oflag & O_CREAT == 0 {
                    return Err(fail(ENOENT));
                }
                let (maxmsg, msgsize) = if w[4] != 0 {
                    if w[2] == 0 || w[2] > MSGS as u64 || w[3] == 0 || w[3] > TEXT_MAX as u64 {
                        return Err(fail(EINVAL));
                    }
                    (w[2] as u16, w[3] as u16)
                } else {
                    (8, TEXT_MAX as u16)
                };
                let q = self.ipc.queue_alloc(true, root)?;
                let x = &mut self.ipc.queues[q];
                x.perm = Perm::new(0, c, w[1]);
                x.name[..name.len()].copy_from_slice(name);
                x.name_len = name.len() as u8;
                x.maxmsg = maxmsg;
                x.msgsize = msgsize;
                x.ctime = c.now;
                (q, true)
            }
        };
        let era = self.ipc.queues[q].era;
        match self.mq_alloc(
            held,
            label,
            root,
            oflag & O_NONBLOCK != 0,
            access,
            (q as u8, era),
        ) {
            Ok(id) => {
                self.ipc.queues[q].opens += 1;
                out.word(u64::from(id));
                Ok(())
            }
            Err(code) => {
                if created {
                    let _ = self.ipc.queue_free(q);
                }
                Err(code)
            }
        }
    }

    fn mq_send(
        &mut self,
        held: &Held,
        w: &[u64],
        c: &Cred,
        bytes: &[u8],
        out: &mut Out,
        wakes: &mut Wakes,
    ) -> Result<Flow, u32> {
        let (_, queue, access, nonblock) = self.mq_slot(held, Endpoint::socket(slot_of(w[0])))?;
        if access == 0 {
            return Err(fail(EBADF));
        }
        let q = self.ipc.mq_queue(queue)?;
        let prio = w[1];
        let x = &self.ipc.queues[q];
        if prio >= MQ_PRIO_MAX {
            return Err(fail(EINVAL));
        }
        if bytes.len() > usize::from(x.msgsize) {
            return Err(fail(EMSGSIZE));
        }
        let queue_full = usize::from(x.count) >= usize::from(x.maxmsg);
        if queue_full || self.ipc.pool_full(q) {
            if nonblock {
                return Err(fail(EAGAIN));
            }
            return Ok(Flow::Wait {
                queue: if queue_full {
                    Ipc::queue_number(q)
                } else {
                    Ipc::pool_number()
                },
                block: Block::Plain,
            });
        }
        let was_empty = x.count == 0;
        let recv_waiting = self.ipc.recv_waiting(q);
        self.ipc.enqueue(q, prio as i64, bytes, true);
        let x = &mut self.ipc.queues[q];
        x.lspid = c.pid;
        x.stime = c.now;
        if was_empty
            && !recv_waiting
            && let Notify::Armed(d, n) = x.notify
        {
            x.notify = Notify::None;
            // With every place taken the oldest notice goes: its thread is not
            // coming, or four more were sent before it ran.
            x.fired.rotate_right(1);
            x.fired[0] = (d, n);
            // The send tells that it fired the registration, so that a
            // sender of the registering process waits for the notice.
            out.word(1);
        }
        Ipc::wake(x.waiters.waiters, wakes);
        Ok(Flow::Done)
    }

    fn mq_receive(
        &mut self,
        held: &Held,
        w: &[u64],
        c: &Cred,
        out: &mut Out,
        wakes: &mut Wakes,
    ) -> Result<Flow, u32> {
        let (_, queue, access, nonblock) = self.mq_slot(held, Endpoint::socket(slot_of(w[0])))?;
        if access == 1 {
            return Err(fail(EBADF));
        }
        let q = self.ipc.mq_queue(queue)?;
        let x = &self.ipc.queues[q];
        if (w[1] as usize) < usize::from(x.msgsize) {
            return Err(fail(EMSGSIZE));
        }
        if x.count == 0 {
            if nonblock {
                return Err(fail(EAGAIN));
            }
            return Ok(Flow::Wait {
                queue: Ipc::queue_number(q),
                block: Block::Recv,
            });
        }
        let head = x.head;
        let m = self.ipc.msgs[usize::from(head)];
        out.word(m.tag as u64);
        out.bytes[..usize::from(m.len)].copy_from_slice(&m.data[..usize::from(m.len)]);
        out.len = usize::from(m.len);
        self.ipc.unlink(q, NIL, head);
        let x = &mut self.ipc.queues[q];
        x.lrpid = c.pid;
        x.rtime = c.now;
        Ipc::wake(x.waiters.waiters, wakes);
        self.ipc.wake_pool(wakes);
        Ok(Flow::Done)
    }

    /// The session `label` went (see [Ipc::gone]).
    pub fn ipc_gone(&mut self, label: u64) -> bool {
        self.ipc.gone(label)
    }

    /// An operation that waited is over.
    pub fn ipc_wait_done(&mut self, label: u64, key: u64, wakes: &mut Wakes) {
        self.ipc.wait_done(label, key, wakes);
    }

    /// An operation starts to wait.
    pub fn ipc_note_wait(&mut self, label: u64, key: u64, queue: u32, block: Block) {
        self.ipc.note_wait(label, key, queue, block);
    }

    /// The operations of the session wait no more.
    pub fn ipc_forget(&mut self, label: u64) {
        self.ipc.forget(label);
    }

    /// Whether a child of `parent` can get the holds of `parent`.
    pub fn ipc_inherit_room(&self, parent: u64) -> bool {
        self.ipc.inherit_room(parent)
    }

    /// A child of fork gets the attachments and opens of its parent.
    pub fn ipc_inherit(&mut self, parent: u64, child: u64) {
        self.ipc.inherit(parent, child);
    }

    /// The session's image was replaced (exec): its holds go. Whether a step
    /// is due.
    pub fn ipc_exec(&mut self, label: u64) -> bool {
        self.ipc.exec(label)
    }

    pub fn ipc_step(&mut self, wakes: &mut Wakes) -> bool {
        self.ipc.step(wakes)
    }

    pub fn ipc_due(&self) -> bool {
        self.ipc.due()
    }

    /// The jobs for the files of segments (see [Ipc::take_jobs]).
    pub fn ipc_take_jobs(
        &mut self,
    ) -> (
        [Option<proto_pipe::jobs::Job>; proto_pipe::jobs::JOBS_MAX],
        bool,
    ) {
        self.ipc.take_jobs()
    }

    /// Whether the file service is to be told of jobs nobody asked it for.
    pub fn ipc_notify_pending(&self) -> bool {
        self.ipc.notify_pending()
    }

    /// The file service was told.
    pub fn ipc_notify_done(&mut self) {
        self.ipc.notify_done();
    }
}

/// The slot of the description a word names (`SOCK_END | slot`).
fn slot_of(word: u64) -> u32 {
    (word as u32) & !SOCK_END
}

#[allow(dead_code)]
const _: () = assert!(MQ_KIND != proto_pipe::sock::STREAM && MQ_KIND != proto_pipe::sock::DGRAM);

#[cfg(test)]
mod tests {
    use super::*;
    use proto_pipe::jobs::Job;

    const WHO: Who = Who {
        uid: 1000,
        gid: 100,
        pid: 7,
        ceiling: 36,
        hold: true,
    };
    const NOW: u64 = 50;

    /// A name for the file of a new segment, as the library draws one.
    fn nonce() -> u64 {
        static NEXT: core::sync::atomic::AtomicU64 =
            core::sync::atomic::AtomicU64::new(0x5eed_0000);
        NEXT.fetch_add(0x9e37, core::sync::atomic::Ordering::Relaxed)
    }

    fn pipes() -> Box<Pipes> {
        Box::new(Pipes::new())
    }

    fn cred() -> Vec<u64> {
        vec![NOW]
    }

    struct Run {
        held: Held,
        wakes: Wakes,
        who: Who,
    }

    impl Run {
        fn new() -> Run {
            Run {
                held: Held::default(),
                wakes: Wakes::default(),
                who: WHO,
            }
        }

        fn call(
            &mut self,
            p: &mut Pipes,
            label: u64,
            op: u32,
            words: &[u64],
            bytes: &[u8],
            key: Option<u64>,
        ) -> (Result<Flow, u32>, Out) {
            let mut call = Call::new(op, words, bytes);
            call.key = key;
            let mut out = Out::new();
            self.wakes = Wakes::default();
            let flow = p.ipc_call(
                &mut self.held,
                label,
                label,
                &call,
                self.who,
                &mut out,
                &mut self.wakes,
            );
            (flow, out)
        }

        fn ok(&mut self, p: &mut Pipes, op: u32, words: &[u64], bytes: &[u8]) -> Out {
            let (flow, out) = self.call(p, 1, op, words, bytes, None);
            assert_eq!(flow, Ok(Flow::Done), "op {op}");
            out
        }

        fn err(&mut self, p: &mut Pipes, op: u32, words: &[u64], bytes: &[u8]) -> u32 {
            let (flow, _) = self.call(p, 1, op, words, bytes, None);
            flow.expect_err("an error") - proto_pipe::ipc::ERRNO
        }
    }

    fn with_cred(words: &[u64]) -> Vec<u64> {
        let mut v = words.to_vec();
        v.extend(cred());
        v
    }

    fn open(r: &mut Run, p: &mut Pipes, name: &[u8], oflag: u64, maxmsg: u64, msgsize: u64) -> u64 {
        let w = with_cred(&[oflag, 0o600, maxmsg, msgsize, 1]);
        r.ok(p, op::MQ_OPEN, &w, name).words[0]
    }

    #[test]
    fn a_queue_hands_out_the_highest_priority_first() {
        let (mut p, mut r) = (pipes(), Run::new());
        let d = open(&mut r, &mut p, b"/q", O_CREAT | 2, 2, 3);
        r.ok(&mut p, op::MQ_SEND, &with_cred(&[d, 0, 0]), b"foo");
        r.ok(&mut p, op::MQ_SEND, &with_cred(&[d, 1, 0]), b"bar");
        assert_eq!(r.err(&mut p, op::MQ_RECV, &with_cred(&[d, 1]), b""), 90);
        let out = r.ok(&mut p, op::MQ_RECV, &with_cred(&[d, 3]), b"");
        assert_eq!((out.words[0], &out.bytes[..out.len]), (1, &b"bar"[..]));
        let out = r.ok(&mut p, op::MQ_RECV, &with_cred(&[d, 3]), b"");
        assert_eq!((out.words[0], &out.bytes[..out.len]), (0, &b"foo"[..]));
    }

    #[test]
    fn a_queue_holds_up_to_the_pool_and_no_more() {
        let (mut p, mut r) = (pipes(), Run::new());
        // mq_maxmsg may be as large as the pool of messages.
        let d = open(&mut r, &mut p, b"/big", O_CREAT | 2, MSGS as u64, 1);
        let out = r.ok(&mut p, op::MQ_GETATTR, &[d], b"");
        assert_eq!(out.words[1], MSGS as u64);
        let w = with_cred(&[O_CREAT | 2, 0o600, MSGS as u64 + 1, 1, 1]);
        assert_eq!(r.err(&mut p, op::MQ_OPEN, &w, b"/bigger"), 22);
    }

    #[test]
    fn equal_priorities_keep_their_order() {
        let (mut p, mut r) = (pipes(), Run::new());
        let d = open(&mut r, &mut p, b"/q", O_CREAT | 2, 4, 1);
        for (prio, text) in [(1, b"a"), (1, b"b"), (2, b"c"), (1, b"d")] {
            r.ok(&mut p, op::MQ_SEND, &with_cred(&[d, prio, 0]), text);
        }
        let mut got = Vec::new();
        for _ in 0..4 {
            let out = r.ok(&mut p, op::MQ_RECV, &with_cred(&[d, 1]), b"");
            got.push(out.bytes[0]);
        }
        assert_eq!(got, b"cabd");
    }

    #[test]
    fn a_full_queue_waits_or_is_eagain_and_a_receive_wakes_the_sender() {
        let (mut p, mut r) = (pipes(), Run::new());
        let d = open(&mut r, &mut p, b"/q", O_CREAT | 2, 1, 1);
        r.ok(&mut p, op::MQ_SEND, &with_cred(&[d, 0, 0]), b"x");
        let (flow, _) = r.call(&mut p, 1, op::MQ_SEND, &with_cred(&[d, 0, 0]), b"y", None);
        let Ok(Flow::Wait { queue, block }) = flow else {
            panic!("{flow:?}");
        };
        assert_eq!(block, Block::Plain);
        p.wait(queue, (9, 9), |_| true).unwrap();
        r.ok(&mut p, op::MQ_RECV, &with_cred(&[d, 1]), b"");
        assert_eq!(r.wakes.iter().collect::<Vec<_>>(), vec![(9, 9)]);
        // The description's flag makes it EAGAIN.
        r.ok(&mut p, op::MQ_SETATTR, &[d, O_NONBLOCK], b"");
        r.ok(&mut p, op::MQ_SEND, &with_cred(&[d, 0, 0]), b"x");
        assert_eq!(r.err(&mut p, op::MQ_SEND, &with_cred(&[d, 0, 0]), b"y"), 11);
    }

    #[test]
    fn an_empty_queue_waits_and_the_message_wakes_the_receiver() {
        let (mut p, mut r) = (pipes(), Run::new());
        let d = open(&mut r, &mut p, b"/q", O_CREAT | 2, 1, 1);
        let (flow, _) = r.call(&mut p, 1, op::MQ_RECV, &with_cred(&[d, 1]), b"", None);
        let Ok(Flow::Wait { queue, block }) = flow else {
            panic!()
        };
        assert_eq!(block, Block::Recv);
        p.wait(queue, (4, 4), |_| true).unwrap();
        r.ok(&mut p, op::MQ_SEND, &with_cred(&[d, 0, 0]), b"z");
        assert_eq!(r.wakes.iter().collect::<Vec<_>>(), vec![(4, 4)]);
    }

    #[test]
    fn the_sizes_of_a_queue_are_checked() {
        let (mut p, mut r) = (pipes(), Run::new());
        let d = open(&mut r, &mut p, b"/q", O_CREAT | 2, 1, 2);
        assert_eq!(
            r.err(&mut p, op::MQ_SEND, &with_cred(&[d, 0, 0]), b"abc"),
            90
        );
        assert_eq!(
            r.err(&mut p, op::MQ_SEND, &with_cred(&[d, 40000, 0]), b"a"),
            22
        );
        let w = with_cred(&[O_CREAT | 2, 0o600, 0, 5, 1]);
        assert_eq!(r.err(&mut p, op::MQ_OPEN, &w, b"/bad"), 22);
        assert_eq!(
            r.err(
                &mut p,
                op::MQ_OPEN,
                &with_cred(&[2, 0, 0, 0, 0]),
                b"noslash"
            ),
            22
        );
        assert_eq!(
            r.err(&mut p, op::MQ_OPEN, &with_cred(&[2, 0, 0, 0, 0]), b"/a/b"),
            22
        );
        assert_eq!(
            r.err(&mut p, op::MQ_OPEN, &with_cred(&[2, 0, 0, 0, 0]), b"/none"),
            2
        );
    }

    #[test]
    fn exclusive_creation_and_permissions() {
        let (mut p, mut r) = (pipes(), Run::new());
        open(&mut r, &mut p, b"/q", O_CREAT | 2, 1, 1);
        let w = with_cred(&[O_CREAT | O_EXCL | 2, 0o600, 1, 1, 1]);
        assert_eq!(r.err(&mut p, op::MQ_OPEN, &w, b"/q"), 17);
        // Another user finds no permission in a mode of 0600.
        let other = with_cred(&[2, 0, 0, 0, 0]);
        r.who = Who {
            uid: 2000,
            gid: 200,
            pid: 8,
            ceiling: 36,
            hold: true,
        };
        assert_eq!(r.err(&mut p, op::MQ_OPEN, &other, b"/q"), 13);
        // Nor may it take the name away.
        assert_eq!(r.err(&mut p, op::MQ_UNLINK, &cred(), b"/q"), 13);
        r.who.uid = 0;
        r.ok(&mut p, op::MQ_OPEN, &other, b"/q");
        r.ok(&mut p, op::MQ_UNLINK, &cred(), b"/q");
    }

    #[test]
    fn an_unlinked_queue_lives_until_its_last_description_closes() {
        let (mut p, mut r) = (pipes(), Run::new());
        let d = open(&mut r, &mut p, b"/q", O_CREAT | 2, 1, 1);
        r.ok(&mut p, op::MQ_SEND, &with_cred(&[d, 0, 0]), b"x");
        r.ok(&mut p, op::MQ_UNLINK, &cred(), b"/q");
        assert_eq!(
            r.err(&mut p, op::MQ_OPEN, &with_cred(&[2, 0, 0, 0, 0]), b"/q"),
            2
        );
        let out = r.ok(&mut p, op::MQ_RECV, &with_cred(&[d, 1]), b"");
        assert_eq!(&out.bytes[..out.len], b"x");
        // A new queue by the name is another one.
        let e = open(&mut r, &mut p, b"/q", O_CREAT | 2, 1, 1);
        assert_ne!(e, d);
        let mut w = Wakes::default();
        p.close_endpoint(&mut r.held, Endpoint::socket(slot_of(d)), &mut w)
            .unwrap();
        // Both queues are alive until their descriptions go: the first one is
        // free now, so the table has one live queue.
        assert_eq!(p.ipc.queues.iter().filter(|q| q.live).count(), 1);
        p.close_endpoint(&mut r.held, Endpoint::socket(slot_of(e)), &mut w)
            .unwrap();
        assert_eq!(
            p.ipc.queues.iter().filter(|q| q.live).count(),
            1,
            "named stays"
        );
        r.ok(&mut p, op::MQ_UNLINK, &cred(), b"/q");
        assert_eq!(p.ipc.queues.iter().filter(|q| q.live).count(), 0);
    }

    #[test]
    fn a_descriptor_is_no_socket_and_the_session_that_goes_lets_it_go() {
        let (mut p, mut r) = (pipes(), Run::new());
        let d = open(&mut r, &mut p, b"/q", O_CREAT | 2, 1, 1);
        let e = Endpoint::socket(slot_of(d));
        let mut w = Wakes::default();
        assert_eq!(
            p.sock_bind(&r.held, e, proto_pipe::sock::Addr::inet(1)),
            Err(proto_pipe::sock::NOT_SOCKET)
        );
        assert_eq!(
            p.read_endpoint(&r.held, e, &mut [0; 4], &mut w),
            Err(proto_pipe::sock::NOT_SOCKET)
        );
        // Clone adds an opener; both closed free the description.
        let mut child = p.clone_endpoints(&r.held, &[e]).unwrap();
        assert_eq!(p.ipc.queues.iter().find(|q| q.live).unwrap().opens, 1);
        assert!(p.gone(&mut r.held));
        while p.step(&mut w) {}
        assert!(p.live_sockets() > 0);
        assert!(p.gone(&mut child));
        while p.step(&mut w) {}
        assert_eq!(p.live_sockets(), 0);
        // The queue is named still.
        assert_eq!(p.ipc.queues.iter().filter(|q| q.live).count(), 1);
    }

    #[test]
    fn a_notification_comes_once_to_the_empty_queue_unless_a_receiver_waits() {
        let (mut p, mut r) = (pipes(), Run::new());
        let d = open(&mut r, &mut p, b"/q", O_CREAT | 2, 2, 1);
        r.ok(&mut p, op::MQ_NOTIFY, &[d, 1], b"");
        assert_eq!(r.err(&mut p, op::MQ_NOTIFY, &[d, 1], b""), 16);
        let (flow, _) = r.call(&mut p, 1, op::MQ_NOTIFY_WAIT, &[d], b"", None);
        let Ok(Flow::Wait { queue, .. }) = flow else {
            panic!()
        };
        p.wait(queue, (5, 5), |_| true).unwrap();
        // The send that fires the registration says so (a sender of the
        // registering process then waits for the notice).
        let sent = r.ok(&mut p, op::MQ_SEND, &with_cred(&[d, 0, 0]), b"a");
        assert_eq!(sent.words[0], 1);
        assert!(r.wakes.iter().any(|w| w == (5, 5)));
        let out = r.ok(&mut p, op::MQ_NOTIFY_WAIT, &[d], b"");
        assert_eq!(out.words[0], 1);
        // Registered again, a second message to a non-empty queue sends nothing.
        r.ok(&mut p, op::MQ_NOTIFY, &[d, 1], b"");
        let sent = r.ok(&mut p, op::MQ_SEND, &with_cred(&[d, 0, 0]), b"b");
        assert_eq!(sent.words[0], 0);
        let (flow, _) = r.call(&mut p, 1, op::MQ_NOTIFY_WAIT, &[d], b"", None);
        assert!(matches!(flow, Ok(Flow::Wait { .. })));
        // Removed, the wait ends with 2.
        r.ok(&mut p, op::MQ_NOTIFY, &[d, 0], b"");
        let out = r.ok(&mut p, op::MQ_NOTIFY_WAIT, &[d], b"");
        assert_eq!(out.words[0], 2);
        // A receiver that waits keeps the notification back.
        r.ok(&mut p, op::MQ_RECV, &with_cred(&[d, 1]), b"");
        r.ok(&mut p, op::MQ_RECV, &with_cred(&[d, 1]), b"");
        r.ok(&mut p, op::MQ_NOTIFY, &[d, 1], b"");
        let (flow, _) = r.call(&mut p, 1, op::MQ_RECV, &with_cred(&[d, 1]), b"", None);
        let Ok(Flow::Wait { queue, block }) = flow else {
            panic!()
        };
        p.ipc_note_wait(1, 77, queue, block);
        r.ok(&mut p, op::MQ_SEND, &with_cred(&[d, 0, 0]), b"c");
        let (flow, _) = r.call(&mut p, 1, op::MQ_NOTIFY_WAIT, &[d], b"", None);
        assert!(matches!(flow, Ok(Flow::Wait { .. })), "still armed");
    }

    /// A wait that comes late for a registration that was removed leaves the
    /// next one of the same descriptor alone.
    #[test]
    fn the_wait_of_a_removed_registration_takes_no_notice_of_the_next() {
        let (mut p, mut r) = (pipes(), Run::new());
        let d = open(&mut r, &mut p, b"/q", O_CREAT | 2, 2, 1);
        let old = r.ok(&mut p, op::MQ_NOTIFY, &[d, 1], b"").words[0];
        r.ok(&mut p, op::MQ_NOTIFY, &[d, 0], b"");
        let new = r.ok(&mut p, op::MQ_NOTIFY, &[d, 1], b"").words[0];
        assert_ne!(old, new);
        let out = r.ok(&mut p, op::MQ_NOTIFY_WAIT, &[d, old], b"");
        assert_eq!(out.words[0], 2, "the old wait took the new registration");
        let (flow, _) = r.call(&mut p, 1, op::MQ_NOTIFY_WAIT, &[d, new], b"", None);
        assert!(matches!(flow, Ok(Flow::Wait { .. })));
        r.ok(&mut p, op::MQ_SEND, &with_cred(&[d, 0, 0]), b"a");
        let out = r.ok(&mut p, op::MQ_NOTIFY_WAIT, &[d, old], b"");
        assert_eq!(out.words[0], 2);
        let out = r.ok(&mut p, op::MQ_NOTIFY_WAIT, &[d, new], b"");
        assert_eq!(out.words[0], 1);
    }

    /// A message ends the registration at once: the next one is made before the
    /// thread of the first ran, and a removal takes no notice back.
    #[test]
    fn a_notice_that_was_sent_leaves_the_place_free() {
        let (mut p, mut r) = (pipes(), Run::new());
        let d = open(&mut r, &mut p, b"/q", O_CREAT | 2, 4, 1);
        let first = r.ok(&mut p, op::MQ_NOTIFY, &[d, 1], b"").words[0];
        r.ok(&mut p, op::MQ_SEND, &with_cred(&[d, 0, 0]), b"a");
        let second = r.ok(&mut p, op::MQ_NOTIFY, &[d, 1], b"").words[0];
        r.ok(&mut p, op::MQ_NOTIFY, &[d, 0], b"");
        let out = r.ok(&mut p, op::MQ_NOTIFY_WAIT, &[d, first], b"");
        assert_eq!(
            out.words[0], 1,
            "a removal took back a notice that was sent"
        );
        let out = r.ok(&mut p, op::MQ_NOTIFY_WAIT, &[d, second], b"");
        assert_eq!(out.words[0], 2);
        let out = r.ok(&mut p, op::MQ_NOTIFY_WAIT, &[d, first], b"");
        assert_eq!(out.words[0], 2, "a notice came twice");
    }

    #[test]
    fn xsi_queues_select_by_type() {
        let (mut p, mut r) = (pipes(), Run::new());
        let id = r
            .ok(&mut p, op::MSG_GET, &with_cred(&[0, 0o600]), b"")
            .words[0];
        for (t, text) in [(3u64, b"c"), (1, b"a"), (2, b"b"), (1, b"d")] {
            r.ok(&mut p, op::MSG_SND, &with_cred(&[id, t, 0]), text);
        }
        let get = |r: &mut Run, p: &mut Pipes, want: i64, flags: u64| -> Result<(u64, u8), u32> {
            let (flow, out) = r.call(
                p,
                1,
                op::MSG_RCV,
                &with_cred(&[id, 8, want as u64, flags]),
                b"",
                None,
            );
            match flow {
                Ok(Flow::Done) => Ok((out.words[0], out.bytes[0])),
                Ok(Flow::Wait { .. }) => Err(0),
                Err(e) => Err(e - proto_pipe::ipc::ERRNO),
            }
        };
        assert_eq!(get(&mut r, &mut p, 2, 0), Ok((2, b'b')));
        assert_eq!(get(&mut r, &mut p, -2, 0), Ok((1, b'a')));
        assert_eq!(get(&mut r, &mut p, 1, MSG_EXCEPT), Ok((3, b'c')));
        assert_eq!(get(&mut r, &mut p, 0, 0), Ok((1, b'd')));
        assert_eq!(get(&mut r, &mut p, 0, IPC_NOWAIT), Err(42));
        assert_eq!(get(&mut r, &mut p, 0, 0), Err(0));
    }

    #[test]
    fn xsi_queues_cut_or_refuse_long_messages_and_stat_and_go() {
        let (mut p, mut r) = (pipes(), Run::new());
        let id = r
            .ok(
                &mut p,
                op::MSG_GET,
                &with_cred(&[5, IPC_CREAT | 0o640]),
                b"",
            )
            .words[0];
        assert_eq!(
            r.ok(&mut p, op::MSG_GET, &with_cred(&[5, 0o640]), b"")
                .words[0],
            id
        );
        assert_eq!(
            r.err(
                &mut p,
                op::MSG_GET,
                &with_cred(&[5, IPC_CREAT | IPC_EXCL]),
                b""
            ),
            17
        );
        assert_eq!(r.err(&mut p, op::MSG_GET, &with_cred(&[6, 0]), b""), 2);
        r.ok(&mut p, op::MSG_SND, &with_cred(&[id, 1, 0]), b"hello");
        assert_eq!(
            r.err(&mut p, op::MSG_RCV, &with_cred(&[id, 2, 0, 0]), b""),
            7
        );
        let out = r.ok(
            &mut p,
            op::MSG_RCV,
            &with_cred(&[id, 2, 0, MSG_NOERROR]),
            b"",
        );
        assert_eq!((out.words[1], out.len), (5, 2));
        let st = r.ok(&mut p, op::MSG_CTL, &with_cred(&[id, IPC_STAT]), b"");
        assert_eq!(st.words[1], 1000);
        assert_eq!(st.words[4], 100);
        assert_eq!(st.words[5], 0o640);
        assert_eq!(st.words[11], 0);
        r.ok(&mut p, op::MSG_CTL, &with_cred(&[id, IPC_RMID]), b"");
        assert_eq!(
            r.err(&mut p, op::MSG_CTL, &with_cred(&[id, IPC_STAT]), b""),
            22
        );
        let (flow, _) = r.call(
            &mut p,
            1,
            op::MSG_SND,
            &with_cred(&[id, 1, 0]),
            b"x",
            Some(3),
        );
        assert_eq!(
            flow,
            Err(proto_pipe::ipc::ERRNO + 43),
            "a waiter finds the queue gone"
        );
        // Another user cannot remove it.
        let id = r
            .ok(&mut p, op::MSG_GET, &with_cred(&[0, 0o666]), b"")
            .words[0];
        let other = with_cred(&[id, IPC_RMID]);
        r.who = Who {
            uid: 2000,
            gid: 200,
            pid: 9,
            ceiling: 36,
            hold: true,
        };
        assert_eq!(r.err(&mut p, op::MSG_CTL, &other, b""), 1);
        r.who.uid = 0;
        r.ok(&mut p, op::MSG_CTL, &other, b"");
    }

    #[test]
    fn a_full_xsi_queue_waits_by_bytes() {
        let (mut p, mut r) = (pipes(), Run::new());
        let id = r
            .ok(&mut p, op::MSG_GET, &with_cred(&[0, 0o600]), b"")
            .words[0];
        let big = [7u8; TEXT_MAX];
        let mut sent = 0;
        loop {
            let (flow, _) = r.call(&mut p, 1, op::MSG_SND, &with_cred(&[id, 1, 1]), &big, None);
            match flow {
                Ok(Flow::Done) => sent += 1,
                Err(e) => {
                    assert_eq!(e - proto_pipe::ipc::ERRNO, 11);
                    break;
                }
                _ => panic!(),
            }
        }
        assert_eq!(sent, QBYTES_DEFAULT as usize / TEXT_MAX);
    }

    fn sem_words(id: u64, ops: &[(u64, i16, i16)]) -> Vec<u64> {
        let mut w = vec![id, ops.len() as u64];
        w.extend(cred());
        for &(num, op, flags) in ops {
            w.extend([num, op as u16 as u64, flags as u16 as u64]);
        }
        w
    }

    fn semctl(id: u64, num: u64, cmd: u64, arg: u64) -> Vec<u64> {
        with_cred(&[id, num, cmd, arg])
    }

    #[test]
    fn semaphores_operate_all_or_none() {
        let (mut p, mut r) = (pipes(), Run::new());
        let id = r
            .ok(&mut p, op::SEM_GET, &with_cred(&[0, 2, 0o600]), b"")
            .words[0];
        r.ok(&mut p, op::SEM_CTL, &semctl(id, 0, SETVAL, 1), b"");
        // Two operations: take from 0 (ok), take from 1 (empty): none applies.
        let w = sem_words(id, &[(0, -1, 0), (1, -1, 0)]);
        let (flow, _) = r.call(&mut p, 1, op::SEM_OP, &w, b"", None);
        let Ok(Flow::Wait { block, .. }) = flow else {
            panic!("{flow:?}")
        };
        assert_eq!(block, Block::Sem(1, false));
        assert_eq!(
            r.ok(&mut p, op::SEM_CTL, &semctl(id, 0, GETVAL, 0), b"")
                .words[0],
            1
        );
        // With IPC_NOWAIT it is EAGAIN.
        let w = sem_words(id, &[(0, -1, 0), (1, -1, IPC_NOWAIT as i16)]);
        assert_eq!(r.err(&mut p, op::SEM_OP, &w, b""), 11);
        // Raise 1 and the pair goes through.
        r.ok(&mut p, op::SEM_CTL, &semctl(id, 1, SETVAL, 1), b"");
        let w = sem_words(id, &[(0, -1, 0), (1, -1, 0)]);
        r.ok(&mut p, op::SEM_OP, &w, b"");
        assert_eq!(
            r.ok(&mut p, op::SEM_CTL, &semctl(id, 0, GETVAL, 0), b"")
                .words[0],
            0
        );
        assert_eq!(
            r.ok(&mut p, op::SEM_CTL, &semctl(id, 0, GETPID, 0), b"")
                .words[0],
            7
        );
        // Wait for zero, errors.
        let w = sem_words(id, &[(0, 0, 0)]);
        r.ok(&mut p, op::SEM_OP, &w, b"");
        assert_eq!(
            r.err(&mut p, op::SEM_OP, &sem_words(id, &[(2, 1, 0)]), b""),
            27
        );
        assert_eq!(
            r.err(
                &mut p,
                op::SEM_OP,
                &sem_words(id, &[(0, 32767, 0), (0, 1, 0)]),
                b""
            ),
            34
        );
    }

    #[test]
    fn a_change_wakes_the_waiters_of_the_set_and_the_counts_follow_them() {
        let (mut p, mut r) = (pipes(), Run::new());
        let id = r
            .ok(&mut p, op::SEM_GET, &with_cred(&[0, 1, 0o600]), b"")
            .words[0];
        let w = sem_words(id, &[(0, -1, 0)]);
        let (flow, _) = r.call(&mut p, 1, op::SEM_OP, &w, b"", None);
        let Ok(Flow::Wait { queue, block }) = flow else {
            panic!()
        };
        p.wait(queue, (3, 3), |_| true).unwrap();
        p.ipc_note_wait(1, 3, queue, block);
        assert_eq!(
            r.ok(&mut p, op::SEM_CTL, &semctl(id, 0, GETNCNT, 0), b"")
                .words[0],
            1
        );
        assert_eq!(
            r.ok(&mut p, op::SEM_CTL, &semctl(id, 0, GETZCNT, 0), b"")
                .words[0],
            0
        );
        r.ok(&mut p, op::SEM_OP, &sem_words(id, &[(0, 1, 0)]), b"");
        assert_eq!(r.wakes.iter().collect::<Vec<_>>(), vec![(3, 3)]);
        p.ipc_wait_done(1, 3, &mut Wakes::default());
        p.unwait(queue, (3, 3));
        assert_eq!(
            r.ok(&mut p, op::SEM_CTL, &semctl(id, 0, GETNCNT, 0), b"")
                .words[0],
            0
        );
        // RMID wakes them too, and a waiter's retry finds EIDRM.
        let (flow, _) = r.call(
            &mut p,
            1,
            op::SEM_OP,
            &sem_words(id, &[(0, -2, 0)]),
            b"",
            None,
        );
        let Ok(Flow::Wait { queue, .. }) = flow else {
            panic!()
        };
        p.wait(queue, (6, 6), |_| true).unwrap();
        r.ok(&mut p, op::SEM_CTL, &semctl(id, 0, IPC_RMID, 0), b"");
        assert_eq!(r.wakes.iter().collect::<Vec<_>>(), vec![(6, 6)]);
        let (flow, _) = r.call(
            &mut p,
            1,
            op::SEM_OP,
            &sem_words(id, &[(0, -2, 0)]),
            b"",
            Some(8),
        );
        assert_eq!(flow, Err(proto_pipe::ipc::ERRNO + 43));
    }

    #[test]
    fn the_adjustments_of_a_session_that_goes_are_made() {
        let (mut p, mut r) = (pipes(), Run::new());
        let id = r
            .ok(&mut p, op::SEM_GET, &with_cred(&[0, 1, 0o600]), b"")
            .words[0];
        r.ok(&mut p, op::SEM_CTL, &semctl(id, 0, SETVAL, 3), b"");
        let (flow, _) = r.call(
            &mut p,
            55,
            op::SEM_OP,
            &sem_words(id, &[(0, -2, SEM_UNDO as i16)]),
            b"",
            None,
        );
        assert_eq!(flow, Ok(Flow::Done));
        assert_eq!(
            r.ok(&mut p, op::SEM_CTL, &semctl(id, 0, GETVAL, 0), b"")
                .words[0],
            1
        );
        // The adjustments cancel: take 2, give 2 with undo: none left.
        let (flow, _) = r.call(
            &mut p,
            56,
            op::SEM_OP,
            &sem_words(id, &[(0, 1, SEM_UNDO as i16)]),
            b"",
            None,
        );
        assert_eq!(flow, Ok(Flow::Done));
        let (flow, _) = r.call(
            &mut p,
            56,
            op::SEM_OP,
            &sem_words(id, &[(0, -1, SEM_UNDO as i16)]),
            b"",
            None,
        );
        assert_eq!(flow, Ok(Flow::Done));
        assert_eq!(p.ipc.undo.iter().filter(|u| u.used).count(), 1);
        assert!(p.ipc_gone(55));
        let mut w = Wakes::default();
        while p.ipc_step(&mut w) {}
        assert_eq!(
            r.ok(&mut p, op::SEM_CTL, &semctl(id, 0, GETVAL, 0), b"")
                .words[0],
            3
        );
        assert!(!p.ipc_due());
    }

    #[test]
    fn a_full_undo_table_leaves_the_set_as_it_was() {
        let (mut p, mut r) = (pipes(), Run::new());
        let id = r
            .ok(&mut p, op::SEM_GET, &with_cred(&[0, 8, 0o600]), b"")
            .words[0];
        for n in 0..8 {
            r.ok(&mut p, op::SEM_CTL, &semctl(id, n, SETVAL, 5), b"");
        }
        let mut filled = 0;
        'fill: for label in 1000..1010u64 {
            for n in 0..8u64 {
                let (flow, _) = r.call(
                    &mut p,
                    label,
                    op::SEM_OP,
                    &sem_words(id, &[(n, -1, SEM_UNDO as i16)]),
                    b"",
                    None,
                );
                match flow {
                    Ok(Flow::Done) => filled += 1,
                    Err(e) => {
                        assert_eq!(e - proto_pipe::ipc::ERRNO, 28);
                        assert_eq!(
                            r.ok(&mut p, op::SEM_CTL, &semctl(id, n, GETVAL, 0), b"")
                                .words[0],
                            1
                        );
                        break 'fill;
                    }
                    _ => panic!(),
                }
            }
        }
        assert_eq!(filled, UNDO_MAX);
    }

    #[test]
    fn semctl_sets_and_reads_all_values() {
        let (mut p, mut r) = (pipes(), Run::new());
        let id = r
            .ok(&mut p, op::SEM_GET, &with_cred(&[0, 3, 0o600]), b"")
            .words[0];
        let mut bytes = Vec::new();
        for v in [1u16, 2, 3] {
            bytes.extend(v.to_le_bytes());
        }
        r.ok(&mut p, op::SEM_CTL, &semctl(id, 0, SETALL, 0), &bytes);
        let out = r.ok(&mut p, op::SEM_CTL, &semctl(id, 0, GETALL, 0), b"");
        assert_eq!(&out.bytes[..out.len], &bytes[..]);
        assert_eq!(
            r.err(&mut p, op::SEM_CTL, &semctl(id, 0, SETALL, 0), &bytes[..4]),
            22
        );
        let st = r.ok(&mut p, op::SEM_CTL, &semctl(id, 0, IPC_STAT, 0), b"");
        assert_eq!((st.words[1], st.words[9]), (1000, 3));
        assert_eq!(
            r.err(&mut p, op::SEM_GET, &with_cred(&[0, 0, 0o600]), b""),
            22
        );
        assert_eq!(
            r.err(&mut p, op::SEM_CTL, &semctl(id, 3, GETVAL, 0), b""),
            22
        );
        assert_eq!(
            r.err(&mut p, op::SEM_CTL, &semctl(id, 0, SETVAL, 40000), b""),
            34
        );
    }

    #[test]
    fn a_segment_is_counted_attached_and_goes_with_its_last_detach() {
        let (mut p, mut r) = (pipes(), Run::new());
        let out = r.ok(
            &mut p,
            op::SHM_GET,
            &with_cred(&[0, 4096, 0o600, nonce()]),
            b"",
        );
        let (id, serial) = (out.words[0], out.words[1]);
        let st = r.ok(&mut p, op::SHM_CTL, &with_cred(&[id, IPC_STAT]), b"");
        assert_eq!(
            (
                st.words[1],
                st.words[4],
                st.words[7],
                st.words[11],
                st.words[13]
            ),
            (1000, 100, 4096, 7, 0)
        );
        assert_eq!(st.words[7 + 6], 0);
        let at = r.ok(&mut p, op::SHM_AT, &with_cred(&[id, 0]), b"");
        assert_eq!((at.words[0], at.words[1]), (serial, 4096));
        let st = r.ok(&mut p, op::SHM_CTL, &with_cred(&[id, IPC_STAT]), b"");
        assert_eq!(st.words[7 + 6], 1);
        let rm = r.ok(&mut p, op::SHM_CTL, &with_cred(&[id, IPC_RMID]), b"");
        assert_eq!(rm.words[0], 0, "attached: it stays");
        assert_eq!(r.err(&mut p, op::SHM_AT, &with_cred(&[id, 0]), b""), 43);
        let dt = r.ok(&mut p, op::SHM_DT, &with_cred(&[id]), b"");
        assert_eq!(
            (dt.words[0], dt.words[1]),
            (1, 0),
            "gone; the library is given no file to remove"
        );
        assert_eq!(
            p.ipc_take_jobs().0[0],
            Some(Job::Remove { serial }),
            "the file service is given the job"
        );
        assert_eq!(
            r.err(&mut p, op::SHM_CTL, &with_cred(&[id, IPC_STAT]), b""),
            22
        );
    }

    #[test]
    fn a_segment_by_key_and_a_session_that_goes_detaches() {
        let (mut p, mut r) = (pipes(), Run::new());
        let id = r
            .ok(
                &mut p,
                op::SHM_GET,
                &with_cred(&[9, 4096, IPC_CREAT | 0o600, nonce()]),
                b"",
            )
            .words[0];
        assert_eq!(
            r.ok(
                &mut p,
                op::SHM_GET,
                &with_cred(&[9, 100, 0o600, nonce()]),
                b""
            )
            .words[0],
            id
        );
        assert_eq!(
            r.err(
                &mut p,
                op::SHM_GET,
                &with_cred(&[9, 8192, 0o600, nonce()]),
                b""
            ),
            22
        );
        assert_eq!(
            r.err(
                &mut p,
                op::SHM_GET,
                &with_cred(&[0, 0, 0o600, nonce()]),
                b""
            ),
            22
        );
        let (flow, _) = r.call(&mut p, 77, op::SHM_AT, &with_cred(&[id, 0]), b"", None);
        assert_eq!(flow, Ok(Flow::Done));
        let st = r.ok(&mut p, op::SHM_CTL, &with_cred(&[id, IPC_STAT]), b"");
        assert_eq!(st.words[7 + 6], 1);
        r.ok(&mut p, op::SHM_CTL, &with_cred(&[id, IPC_RMID]), b"");
        assert!(p.ipc_gone(77));
        let mut w = Wakes::default();
        while p.ipc_step(&mut w) {}
        // The segment went with the session that held it.
        assert_eq!(p.ipc.segs.iter().filter(|s| s.live).count(), 0);
    }

    #[test]
    fn named_counts_check_the_entire_wire_word_before_narrowing() {
        let (mut p, mut r) = (pipes(), Run::new());
        let max = i32::MAX as u64;
        let open = |value| with_cred(&[O_CREAT | O_EXCL, 0o600, value]);
        for value in [max + 1, 1 << 32, u64::MAX] {
            assert_eq!(r.err(&mut p, op::NSEM_OPEN, &open(value), b"/s"), EINVAL);
        }
        let id = r.ok(&mut p, op::NSEM_OPEN, &open(max), b"/s").words[0];
        assert_eq!(
            r.err(&mut p, op::NSEM_POST, &with_cred(&[id]), b""),
            EOVERFLOW
        );
        assert_eq!(r.ok(&mut p, op::NSEM_VALUE, &[id], b"").words[0], max);
        r.ok(&mut p, op::NSEM_WAIT, &with_cred(&[id, 1]), b"");
        assert_eq!(r.ok(&mut p, op::NSEM_VALUE, &[id], b"").words[0], max - 1);
        r.ok(&mut p, op::NSEM_POST, &with_cred(&[id]), b"");
        assert_eq!(r.ok(&mut p, op::NSEM_VALUE, &[id], b"").words[0], max);
    }

    #[test]
    fn named_semaphores_count_waits_and_go_with_the_last_close() {
        let (mut p, mut r) = (pipes(), Run::new());
        let w = with_cred(&[O_CREAT | O_EXCL, 0o600, 1]);
        let id = r.ok(&mut p, op::NSEM_OPEN, &w, b"/s").words[0];
        assert_eq!(r.err(&mut p, op::NSEM_OPEN, &w, b"/s"), 17);
        assert_eq!(
            r.ok(&mut p, op::NSEM_OPEN, &with_cred(&[0, 0, 0]), b"/s")
                .words[0],
            id
        );
        r.ok(&mut p, op::NSEM_WAIT, &with_cred(&[id, 0]), b"");
        let (flow, _) = r.call(&mut p, 1, op::NSEM_WAIT, &with_cred(&[id, 0]), b"", None);
        let Ok(Flow::Wait { queue, block }) = flow else {
            panic!()
        };
        p.ipc_note_wait(1, 2, queue, block);
        assert_eq!(r.err(&mut p, op::NSEM_WAIT, &with_cred(&[id, 1]), b""), 11);
        r.ok(&mut p, op::NSEM_POST, &with_cred(&[id]), b"");
        assert_eq!(r.wakes.iter().collect::<Vec<_>>(), vec![(1, 2)]);
        assert_eq!(
            r.ok(&mut p, op::NSEM_VALUE, &[id], b"").words[0],
            0,
            "the post gave its unit to the waiter"
        );
        r.ok(&mut p, op::NSEM_UNLINK, &cred(), b"/s");
        assert_eq!(
            r.err(&mut p, op::NSEM_OPEN, &with_cred(&[0, 0, 0]), b"/s"),
            2
        );
        r.ok(&mut p, op::NSEM_CLOSE, &[id], b"");
        assert!(p.ipc.sems[0].live, "one open is left");
        r.ok(&mut p, op::NSEM_CLOSE, &[id], b"");
        assert!(!p.ipc.sems.iter().any(|s| s.live));
        // A session that goes closes what it opened.
        let id = r
            .ok(
                &mut p,
                op::NSEM_OPEN,
                &with_cred(&[O_CREAT, 0o600, 0]),
                b"/t",
            )
            .words[0];
        r.ok(&mut p, op::NSEM_UNLINK, &cred(), b"/t");
        assert!(p.ipc.sems[0].live);
        assert!(p.ipc_gone(1));
        let mut w = Wakes::default();
        while p.ipc_step(&mut w) {}
        let _ = id;
        assert!(!p.ipc.sems.iter().any(|s| s.live));
    }

    /// Starts the wait of the operation `n` (place `n`) of the session `label`
    /// on the named semaphore `id` at `level`; whether it waits.
    fn nsem_wait_at(r: &mut Run, p: &mut Pipes, label: u64, n: u64, id: u64, level: u64) {
        let words = [id, 0, NOW, level];
        let (flow, _) = r.call(p, label, op::NSEM_WAIT, &words, b"", None);
        let Ok(Flow::Wait { queue, block }) = flow else {
            panic!("the wait {n} did not wait: {flow:?}")
        };
        assert_eq!(block, Block::Named(level as u8));
        p.ipc_note_wait(label, n, queue, block);
    }

    /// The session `label` opens the named semaphore `name` that exists.
    fn nsem_join(r: &mut Run, p: &mut Pipes, label: u64, name: &[u8]) -> u64 {
        let (flow, out) = r.call(p, label, op::NSEM_OPEN, &with_cred(&[0, 0, 0]), name, None);
        assert_eq!(flow, Ok(Flow::Done));
        out.words[0]
    }

    /// The take of the operation `n` that was given the unit: whether it got
    /// the semaphore.
    fn nsem_take(r: &mut Run, p: &mut Pipes, label: u64, n: u64, id: u64) -> bool {
        let words = [id, 0, NOW];
        let (flow, _) = r.call(p, label, op::NSEM_WAIT, &words, b"", Some(n));
        match flow {
            Ok(Flow::Done) => {
                p.ipc_wait_done(label, n, &mut r.wakes);
                true
            }
            Ok(Flow::Wait { .. }) => false,
            other => panic!("{other:?}"),
        }
    }

    /// The steps the service takes until none is due, one wake at most in
    /// each: the operations they told.
    fn drain(p: &mut Pipes) -> Vec<Waiter> {
        let mut told = Vec::new();
        for _ in 0..1000 {
            let mut w = Wakes::default();
            let more = p.ipc_step(&mut w);
            let got: Vec<_> = w.iter().collect();
            assert!(got.len() <= 1, "a step wakes at most one: {got:?}");
            told.extend(got);
            if !more {
                return told;
            }
        }
        panic!("steps never end");
    }

    #[test]
    fn a_named_semaphore_wakes_one_waiter_by_level_then_age() {
        let (mut p, mut r) = (pipes(), Run::new());
        let w = with_cred(&[O_CREAT, 0o600, 0]);
        let id = r.ok(&mut p, op::NSEM_OPEN, &w, b"/q").words[0];
        // Twelve waiters, more than a wait queue holds (eight): levels in
        // an order that is neither rising nor falling, two of them equal.
        let levels = [5u64, 9, 1, 20, 7, 20, 3, 12, 9, 2, 15, 8];
        for (i, level) in levels.iter().enumerate() {
            nsem_wait_at(&mut r, &mut p, 1, i as u64 + 1, id, *level);
        }
        let mut order = Vec::new();
        for _ in 0..levels.len() {
            r.ok(&mut p, op::NSEM_POST, &with_cred(&[id]), b"");
            let woken: Vec<_> = r.wakes.iter().collect();
            assert_eq!(woken.len(), 1, "a post wakes one waiter");
            let n = woken[0].1;
            order.push(levels[n as usize - 1]);
            assert!(nsem_take(&mut r, &mut p, 1, n, id));
        }
        assert_eq!(order, vec![20, 20, 15, 12, 9, 9, 8, 7, 5, 3, 2, 1]);
        assert_eq!(p.ipc.counted, 0);
        assert_eq!(r.ok(&mut p, op::NSEM_VALUE, &[id], b"").words[0], 0);
    }

    /// Starts the wait by address of the operation `n` of the session `label`
    /// on the word (kind 1, key `key`, offset `off`) at `level`.
    fn addr_wait_at(
        r: &mut Run,
        p: &mut Pipes,
        label: u64,
        n: u64,
        key: u64,
        off: u64,
        level: u64,
    ) {
        let (flow, _) = r.call(p, label, op::ADDR_WAIT, &[1, key, off, level], b"", None);
        let Ok(Flow::Wait { queue, block }) = flow else {
            panic!("the wait {n} did not wait: {flow:?}")
        };
        p.ipc_note_wait(label, n, queue, block);
    }

    /// The take of the operation `n`: whether it got its wake.
    fn addr_take(r: &mut Run, p: &mut Pipes, label: u64, n: u64, key: u64, off: u64) -> bool {
        let (flow, _) = r.call(p, label, op::ADDR_WAIT, &[1, key, off, 0], b"", Some(n));
        match flow {
            Ok(Flow::Done) => {
                p.ipc_wait_done(label, n, &mut r.wakes);
                true
            }
            Ok(Flow::Wait { .. }) => false,
            other => panic!("{other:?}"),
        }
    }

    fn addr_wake_all(r: &mut Run, p: &mut Pipes, key: u64, off: u64, count: u64) -> u64 {
        r.ok(p, op::ADDR_WAKE, &[1, key, off, count], b"").words[0]
    }

    #[test]
    fn a_wake_by_address_wakes_the_waiters_of_that_word_by_level_then_age() {
        let (mut p, mut r) = (pipes(), Run::new());
        let levels = [5u64, 9, 1, 20, 7, 20];
        for (i, level) in levels.iter().enumerate() {
            // Two sessions; the word is the same, another offset and another
            // key have waiters of their own.
            addr_wait_at(
                &mut r,
                &mut p,
                1 + i as u64 % 2,
                i as u64 + 1,
                77,
                64,
                *level,
            );
        }
        addr_wait_at(&mut r, &mut p, 1, 20, 77, 68, 30);
        addr_wait_at(&mut r, &mut p, 1, 21, 78, 64, 30);
        assert_eq!(addr_wake_all(&mut r, &mut p, 77, 64, 0), 0);
        assert_eq!(addr_wake_all(&mut r, &mut p, 99, 64, 3), 0);
        let mut order = Vec::new();
        for _ in 0..levels.len() {
            assert_eq!(addr_wake_all(&mut r, &mut p, 77, 64, 1), 1);
            let woken: Vec<_> = r.wakes.iter().collect();
            assert_eq!(woken.len(), 1);
            let n = woken[0].1;
            order.push(levels[n as usize - 1]);
            assert!(addr_take(&mut r, &mut p, woken[0].0, n, 77, 64));
        }
        assert_eq!(order, vec![20, 20, 9, 7, 5, 1]);
        assert_eq!(addr_wake_all(&mut r, &mut p, 77, 64, 5), 0);
        // The two other words still wait.
        assert_eq!(p.ipc.counted, 2);
    }

    /// A caller the process service does not vouch for as a holder of the
    /// object, for writing, stands in no table and wakes nobody; its call
    /// is EPERM (the layer falls back to polling its own word).
    #[test]
    fn a_wait_or_wake_by_address_needs_the_right_to_the_object() {
        let (mut p, mut r) = (pipes(), Run::new());
        addr_wait_at(&mut r, &mut p, 1, 1, 77, 64, 10);
        let used = |p: &Pipes| p.ipc.blocked.iter().filter(|b| b.used).count();
        assert_eq!(used(&p), 1);
        // A stranger's wait, at the highest level: refused, nothing stands.
        r.who.hold = false;
        let (flow, _) = r.call(&mut p, 2, op::ADDR_WAIT, &[1, 77, 64, 255], b"", None);
        assert_eq!(flow, Err(proto_pipe::ipc::ERRNO + EPERM));
        assert_eq!(used(&p), 1, "no waiter was put in the table");
        assert_eq!(p.ipc.counted, 1);
        // Its wake finds nobody to give to the legitimate waiter.
        let (flow, _) = r.call(&mut p, 2, op::ADDR_WAKE, &[1, 77, 64, 4], b"", None);
        assert_eq!(flow, Err(proto_pipe::ipc::ERRNO + EPERM));
        assert_eq!(r.wakes.iter().count(), 0, "nobody was woken");
        // The holder's wake reaches its waiter, which no one took the place of.
        r.who.hold = true;
        assert_eq!(addr_wake_all(&mut r, &mut p, 77, 64, 1), 1);
        assert_eq!(r.wakes.iter().collect::<Vec<_>>(), vec![(1, 1)]);
        // A waiter that stands takes its wake though the right is not asked
        // again at the take: the table is the check.
        r.who.hold = false;
        assert!(addr_take(&mut r, &mut p, 1, 1, 77, 64));
        assert_eq!(p.ipc.counted, 0);
    }

    /// The level of a waiter is its claim cut to the ceiling of its process.
    #[test]
    fn the_level_of_a_waiter_is_cut_to_the_ceiling_of_its_process() {
        let (mut p, mut r) = (pipes(), Run::new());
        r.who.ceiling = 30;
        let (flow, _) = r.call(&mut p, 1, op::ADDR_WAIT, &[1, 5, 0, 255], b"", None);
        let Ok(Flow::Wait { block, .. }) = flow else {
            panic!("{flow:?}")
        };
        assert_eq!(block, Block::Addr(30));
        let (flow, _) = r.call(&mut p, 1, op::ADDR_WAIT, &[1, 5, 4, 12], b"", None);
        let Ok(Flow::Wait { block, .. }) = flow else {
            panic!("{flow:?}")
        };
        assert_eq!(block, Block::Addr(12), "a lower claim stands");
        let w = with_cred(&[O_CREAT, 0o600, 0]);
        let id = r.ok(&mut p, op::NSEM_OPEN, &w, b"/lv").words[0];
        let (flow, _) = r.call(&mut p, 1, op::NSEM_WAIT, &[id, 0, NOW, 255], b"", None);
        let Ok(Flow::Wait { block, .. }) = flow else {
            panic!("{flow:?}")
        };
        assert_eq!(block, Block::Named(30));
    }

    /// A named semaphore is waited on and posted by the sessions that opened
    /// it; a session that knows its number has nothing of it.
    #[test]
    fn a_named_semaphore_is_waited_on_and_posted_by_its_openers() {
        let (mut p, mut r) = (pipes(), Run::new());
        let w = with_cred(&[O_CREAT, 0o600, 1]);
        let id = r.ok(&mut p, op::NSEM_OPEN, &w, b"/own").words[0];
        // Session 2 has not opened it: no wait, no try-wait, no post.
        for words in [[id, 0, NOW, 255], [id, 1, NOW, 0]] {
            let (flow, _) = r.call(&mut p, 2, op::NSEM_WAIT, &words, b"", None);
            assert_eq!(flow, Err(proto_pipe::ipc::ERRNO + EPERM));
        }
        let (flow, _) = r.call(&mut p, 2, op::NSEM_POST, &with_cred(&[id]), b"", None);
        assert_eq!(flow, Err(proto_pipe::ipc::ERRNO + EPERM));
        assert_eq!(
            r.ok(&mut p, op::NSEM_VALUE, &[id], b"").words[0],
            1,
            "untouched"
        );
        let (flow, _) = r.call(&mut p, 2, op::NSEM_VALUE, &[id], b"", None);
        assert_eq!(
            flow,
            Err(proto_pipe::ipc::ERRNO + EPERM),
            "no value to a stranger"
        );
        assert_eq!(p.ipc.counted, 0);
        // The opener may, and a session that opened it after may too.
        nsem_join(&mut r, &mut p, 2, b"/own");
        let (flow, _) = r.call(&mut p, 2, op::NSEM_WAIT, &[id, 1, NOW, 0], b"", None);
        assert_eq!(flow, Ok(Flow::Done));
        // Closing takes the right with it.
        let (flow, _) = r.call(&mut p, 2, op::NSEM_CLOSE, &[id], b"", None);
        assert_eq!(flow, Ok(Flow::Done));
        let (flow, _) = r.call(&mut p, 2, op::NSEM_POST, &with_cred(&[id]), b"", None);
        assert_eq!(flow, Err(proto_pipe::ipc::ERRNO + EPERM));
    }

    #[test]
    fn a_broadcast_by_address_wakes_a_list_at_a_time() {
        let (mut p, mut r) = (pipes(), Run::new());
        for n in 1..=40u64 {
            addr_wait_at(&mut r, &mut p, 1, n, 5, 0, n % 7);
        }
        let mut total = 0;
        let mut calls = 0;
        loop {
            let woken = addr_wake_all(&mut r, &mut p, 5, 0, i32::MAX as u64);
            total += woken;
            calls += 1;
            if woken < proto_pipe::ipc::op::ADDR_WAKE_MAX as u64 {
                break;
            }
        }
        assert_eq!((total, calls), (40, 11));
        for n in 1..=40u64 {
            assert!(addr_take(&mut r, &mut p, 1, n, 5, 0));
        }
        assert_eq!(p.ipc.counted, 0);
    }

    #[test]
    fn a_waiter_by_address_that_leaves_with_the_wake_hands_it_on() {
        let (mut p, mut r) = (pipes(), Run::new());
        addr_wait_at(&mut r, &mut p, 1, 1, 5, 0, 10);
        addr_wait_at(&mut r, &mut p, 2, 2, 5, 0, 4);
        assert_eq!(addr_wake_all(&mut r, &mut p, 5, 0, 1), 1);
        assert_eq!(r.wakes.iter().collect::<Vec<_>>(), vec![(1, 1)]);
        // The wake is the first one's: the second is not woken by the next
        // wake before the first has left, and its take waits.
        assert!(!addr_take(&mut r, &mut p, 2, 2, 5, 0));
        // The first leaves (a signal, a deadline): the second gets the wake.
        let mut wakes = Wakes::default();
        p.ipc_wait_done(1, 1, &mut wakes);
        assert_eq!(wakes.iter().collect::<Vec<_>>(), vec![(2, 2)]);
        assert!(addr_take(&mut r, &mut p, 2, 2, 5, 0));
        // With nobody else waiting the wake goes nowhere.
        addr_wait_at(&mut r, &mut p, 1, 3, 5, 0, 1);
        assert_eq!(addr_wake_all(&mut r, &mut p, 5, 0, 1), 1);
        let mut wakes = Wakes::default();
        p.ipc_wait_done(1, 3, &mut wakes);
        assert_eq!(wakes.iter().count(), 0);
        assert_eq!(p.ipc.counted, 0);
        // A session that goes holding a wake: a step tells the next waiter.
        addr_wait_at(&mut r, &mut p, 7, 5, 6, 8, 9);
        addr_wait_at(&mut r, &mut p, 8, 6, 6, 8, 3);
        assert_eq!(addr_wake_all(&mut r, &mut p, 6, 8, 1), 1);
        assert_eq!(r.wakes.iter().collect::<Vec<_>>(), vec![(7, 5)]);
        p.ipc_forget(7);
        assert!(p.ipc_due());
        assert_eq!(drain(&mut p), vec![(8, 6)]);
        assert!(!p.ipc_due());
        assert!(addr_take(&mut r, &mut p, 8, 6, 6, 8));
        assert_eq!(p.ipc.counted, 0);
    }

    #[test]
    fn a_wake_that_a_cancel_passes_on_with_no_room_is_told_by_a_step() {
        let (mut p, mut r) = (pipes(), Run::new());
        addr_wait_at(&mut r, &mut p, 1, 1, 5, 0, 9);
        addr_wait_at(&mut r, &mut p, 1, 2, 5, 0, 3);
        assert_eq!(addr_wake_all(&mut r, &mut p, 5, 0, 1), 1);
        // The lists of wakes are full when the first leaves.
        let mut wakes = Wakes::default();
        while wakes.push((9, 9)) {}
        p.ipc_wait_done(1, 1, &mut wakes);
        assert!(p.ipc_due());
        // The second's take gets it before the step does.
        assert!(addr_take(&mut r, &mut p, 1, 2, 5, 0));
        assert!(!p.ipc_due());
    }

    #[test]
    fn equal_levels_wake_in_the_order_of_arrival() {
        let (mut p, mut r) = (pipes(), Run::new());
        let id = r
            .ok(
                &mut p,
                op::NSEM_OPEN,
                &with_cred(&[O_CREAT, 0o600, 0]),
                b"/e",
            )
            .words[0];
        // Places in the table do not follow the arrival: 3, 1, 2.
        for n in [3u64, 1, 2] {
            nsem_wait_at(&mut r, &mut p, 1, n, id, 4);
        }
        let mut order = Vec::new();
        for _ in 0..3 {
            r.ok(&mut p, op::NSEM_POST, &with_cred(&[id]), b"");
            let n = r.wakes.iter().next().unwrap().1;
            order.push(n);
            assert!(nsem_take(&mut r, &mut p, 1, n, id));
        }
        assert_eq!(order, vec![3, 1, 2]);
    }

    #[test]
    fn a_post_hands_its_unit_to_the_first_waiter_and_nobody_overtakes_it() {
        let (mut p, mut r) = (pipes(), Run::new());
        let id = r
            .ok(
                &mut p,
                op::NSEM_OPEN,
                &with_cred(&[O_CREAT, 0o600, 0]),
                b"/p",
            )
            .words[0];
        nsem_wait_at(&mut r, &mut p, 1, 1, id, 10);
        nsem_wait_at(&mut r, &mut p, 1, 2, id, 5);
        r.ok(&mut p, op::NSEM_POST, &with_cred(&[id]), b"");
        assert_eq!(r.wakes.iter().collect::<Vec<_>>(), vec![(1, 1)]);
        // The unit is the waiter's, not the value's: `sem_getvalue` says 0,
        // a `sem_trywait` and a new `sem_wait` do not get it, the other
        // waiter's take waits on.
        assert_eq!(r.ok(&mut p, op::NSEM_VALUE, &[id], b"").words[0], 0);
        assert_eq!(r.err(&mut p, op::NSEM_WAIT, &with_cred(&[id, 1]), b""), 11);
        let (flow, _) = r.call(&mut p, 1, op::NSEM_WAIT, &[id, 0, NOW, 30], b"", None);
        assert!(matches!(flow, Ok(Flow::Wait { .. })));
        assert!(!nsem_take(&mut r, &mut p, 1, 2, id));
        // The waiter that was given it leaves (a signal, a deadline): the next
        // waiter gets the unit.
        let mut wakes = Wakes::default();
        p.ipc_wait_done(1, 1, &mut wakes);
        assert_eq!(wakes.iter().collect::<Vec<_>>(), vec![(1, 2)]);
        assert!(nsem_take(&mut r, &mut p, 1, 2, id));
        assert_eq!(r.ok(&mut p, op::NSEM_VALUE, &[id], b"").words[0], 0);
        // With nobody else waiting the unit goes back to the value.
        nsem_wait_at(&mut r, &mut p, 1, 4, id, 1);
        r.ok(&mut p, op::NSEM_POST, &with_cred(&[id]), b"");
        let mut wakes = Wakes::default();
        p.ipc_wait_done(1, 4, &mut wakes);
        assert_eq!(wakes.iter().count(), 0);
        assert_eq!(r.ok(&mut p, op::NSEM_VALUE, &[id], b"").words[0], 1);
        r.ok(&mut p, op::NSEM_WAIT, &with_cred(&[id, 0]), b"");
        // A session that goes with a granted waiter owes its unit to the
        // others, handed on by a step.
        nsem_join(&mut r, &mut p, 7, b"/p");
        nsem_join(&mut r, &mut p, 8, b"/p");
        nsem_wait_at(&mut r, &mut p, 7, 5, id, 9);
        nsem_wait_at(&mut r, &mut p, 8, 6, id, 3);
        r.ok(&mut p, op::NSEM_POST, &with_cred(&[id]), b"");
        assert_eq!(r.wakes.iter().collect::<Vec<_>>(), vec![(7, 5)]);
        p.ipc_forget(7);
        assert!(p.ipc_due());
        assert_eq!(drain(&mut p), vec![(8, 6)]);
    }

    #[test]
    fn a_session_that_goes_with_many_granted_waiters_hands_their_units_on_one_step_each() {
        let (mut p, mut r) = (pipes(), Run::new());
        let id = r
            .ok(
                &mut p,
                op::NSEM_OPEN,
                &with_cred(&[O_CREAT, 0o600, 0]),
                b"/m",
            )
            .words[0];
        // Twenty-four waiters of one session, and thirty of others.
        for n in 1..=24u64 {
            nsem_wait_at(&mut r, &mut p, 1, n, id, 4);
        }
        nsem_join(&mut r, &mut p, 2, b"/m");
        for n in 25..=54u64 {
            nsem_wait_at(&mut r, &mut p, 2, n, id, 3);
        }
        for _ in 0..24 {
            r.ok(&mut p, op::NSEM_POST, &with_cred(&[id]), b"");
        }
        // The session that held the units goes: no wake in the call, and the
        // units reach the others in steps of one wake.
        p.ipc_forget(1);
        let told = drain(&mut p);
        assert_eq!(told.len(), 24);
        assert!(told.iter().all(|&(label, _)| label == 2));
        assert_eq!(p.ipc.counted, 30);
    }

    #[test]
    fn the_last_close_tells_every_waiter_one_in_each_step() {
        let (mut p, mut r) = (pipes(), Run::new());
        let id = r
            .ok(
                &mut p,
                op::NSEM_OPEN,
                &with_cred(&[O_CREAT, 0o600, 0]),
                b"/z",
            )
            .words[0];
        for n in 1..=30u64 {
            nsem_wait_at(&mut r, &mut p, 1, n, id, 4);
        }
        r.ok(&mut p, op::NSEM_UNLINK, &cred(), b"/z");
        r.ok(&mut p, op::NSEM_CLOSE, &[id], b"");
        let mut told = drain(&mut p);
        told.sort();
        assert_eq!(told, (1..=30u64).map(|n| (1, n)).collect::<Vec<_>>());
        // They find it gone; a semaphore made in the same place is not theirs.
        let (flow, _) = r.call(&mut p, 1, op::NSEM_WAIT, &[id, 0, NOW], b"", Some(1));
        assert_eq!(flow, Err(proto_pipe::ipc::ERRNO + 43));
        let next = r
            .ok(
                &mut p,
                op::NSEM_OPEN,
                &with_cred(&[O_CREAT, 0o600, 0]),
                b"/y",
            )
            .words[0];
        assert_eq!((next - 1) & 31, (id - 1) & 31);
        nsem_join(&mut r, &mut p, 2, b"/y");
        nsem_wait_at(&mut r, &mut p, 2, 40, next, 4);
        r.ok(&mut p, op::NSEM_POST, &with_cred(&[next]), b"");
        assert_eq!(r.wakes.iter().collect::<Vec<_>>(), vec![(2, 40)]);
    }

    #[test]
    fn the_death_of_the_last_holder_tells_a_waiter_that_closed_before() {
        let (mut p, mut r) = (pipes(), Run::new());
        let w = with_cred(&[O_CREAT, 0o600, 0]);
        let (flow, out) = r.call(&mut p, 1, op::NSEM_OPEN, &w, b"/h", None);
        assert_eq!(flow, Ok(Flow::Done));
        let id = out.words[0];
        let (flow, _) = r.call(
            &mut p,
            2,
            op::NSEM_OPEN,
            &with_cred(&[0, 0, 0]),
            b"/h",
            None,
        );
        assert_eq!(flow, Ok(Flow::Done));
        // A thread of the process 1 waits while another thread closes.
        nsem_wait_at(&mut r, &mut p, 1, 7, id, 4);
        let (flow, _) = r.call(&mut p, 1, op::NSEM_CLOSE, &[id], b"", None);
        assert_eq!(flow, Ok(Flow::Done));
        r.ok(&mut p, op::NSEM_UNLINK, &cred(), b"/h");
        assert!(p.ipc.sems[0].live, "the process 2 holds it");
        assert!(p.ipc_gone(2));
        assert_eq!(drain(&mut p), vec![(1, 7)]);
        assert!(!p.ipc.sems.iter().any(|s| s.live));
    }

    #[test]
    fn the_limits_of_a_root_hold() {
        let (mut p, mut r) = (pipes(), Run::new());
        for i in 0..ROOT_OBJECTS {
            r.ok(&mut p, op::MSG_GET, &with_cred(&[0, 0o600]), b"");
            let _ = i;
        }
        assert_eq!(r.err(&mut p, op::MSG_GET, &with_cred(&[0, 0o600]), b""), 28);
        // Another root has its own share.
        let (flow, _) = {
            let mut call = Call::new(op::MSG_GET, &with_cred(&[0, 0o600]), b"");
            call.key = None;
            let mut out = Out::new();
            let mut w = Wakes::default();
            (
                p.ipc_call(&mut r.held, 1, 2, &call, WHO, &mut out, &mut w),
                out,
            )
        };
        assert_eq!(flow, Ok(Flow::Done));
    }

    #[test]
    fn a_wait_queue_is_beyond_the_sockets_and_dead_ones_are_refused() {
        let mut p = pipes();
        assert!(
            p.wait(QUEUE_BASE, (1, 1), |_| true).is_err(),
            "no queue yet"
        );
        let mut r = Run::new();
        r.ok(&mut p, op::MSG_GET, &with_cred(&[0, 0o600]), b"");
        assert!(p.wait(QUEUE_BASE, (1, 1), |_| true).is_ok());
        assert!(
            p.wait(QUEUE_BASE + WAIT_QUEUES as u32, (1, 1), |_| true)
                .is_err()
        );
        p.unwait(QUEUE_BASE, (1, 1));
    }

    #[test]
    fn a_sender_that_waits_for_the_pool_wakes_when_any_message_goes() {
        let (mut p, mut r) = (pipes(), Run::new());
        let mut ids = Vec::new();
        for _ in 0..3 {
            ids.push(
                r.ok(&mut p, op::MSG_GET, &with_cred(&[0, 0o600]), b"")
                    .words[0],
            );
        }
        // Two queues of 16 take the share of the root (32 of 64).
        for id in &ids[..2] {
            for _ in 0..QUEUE_MSGS {
                r.ok(&mut p, op::MSG_SND, &with_cred(&[*id, 1, 1]), b"x");
            }
        }
        assert_eq!(
            r.err(&mut p, op::MSG_SND, &with_cred(&[ids[2], 1, 1]), b"x"),
            11
        );
        let (flow, _) = r.call(
            &mut p,
            1,
            op::MSG_SND,
            &with_cred(&[ids[2], 1, 0]),
            b"x",
            None,
        );
        let Ok(Flow::Wait { queue, .. }) = flow else {
            panic!("{flow:?}")
        };
        assert_eq!(
            queue,
            Ipc::pool_number(),
            "its own queue has room: the pool is what it waits for"
        );
        p.wait(queue, (7, 7), |_| true).unwrap();
        // A receive from another queue of the tree frees a place and wakes it.
        r.ok(&mut p, op::MSG_RCV, &with_cred(&[ids[0], 8, 0, 0]), b"");
        assert!(r.wakes.iter().any(|w| w == (7, 7)));
        // The same for a queue of POSIX.
        r.ok(&mut p, op::MSG_SND, &with_cred(&[ids[0], 1, 1]), b"x");
        let d = open(&mut r, &mut p, b"/pool", O_CREAT | 2, 4, 1);
        let (flow, _) = r.call(&mut p, 1, op::MQ_SEND, &with_cred(&[d, 0, 0]), b"z", None);
        assert!(matches!(flow, Ok(Flow::Wait { queue, .. }) if queue == Ipc::pool_number()));
    }

    #[test]
    fn a_root_that_used_its_share_leaves_the_pool_to_the_others() {
        let (mut p, mut r) = (pipes(), Run::new());
        let a = r
            .ok(&mut p, op::MSG_GET, &with_cred(&[0, 0o600]), b"")
            .words[0];
        let b = r
            .ok(&mut p, op::MSG_GET, &with_cred(&[0, 0o600]), b"")
            .words[0];
        for id in [a, b] {
            for _ in 0..QUEUE_MSGS {
                r.ok(&mut p, op::MSG_SND, &with_cred(&[id, 1, 1]), b"x");
            }
        }
        // Another root, its own queue: the pool has room for it.
        let mut call = Call::new(op::MSG_GET, &with_cred(&[0, 0o600]), b"");
        call.key = None;
        let (mut out, mut w) = (Out::new(), Wakes::default());
        p.ipc_call(&mut r.held, 5, 5, &call, WHO, &mut out, &mut w)
            .unwrap();
        let other = out.words[0];
        let call = Call::new(op::MSG_SND, &with_cred(&[other, 1, 1]), b"y");
        assert_eq!(
            p.ipc_call(&mut r.held, 5, 5, &call, WHO, &mut out, &mut w),
            Ok(Flow::Done)
        );
    }

    #[test]
    fn a_child_holds_what_its_parent_holds_and_exec_lets_it_go() {
        let (mut p, mut r) = (pipes(), Run::new());
        let out = r.ok(
            &mut p,
            op::SHM_GET,
            &with_cred(&[0, 4096, 0o600, nonce()]),
            b"",
        );
        let id = out.words[0];
        let (flow, _) = r.call(&mut p, 10, op::SHM_AT, &with_cred(&[id, 0]), b"", None);
        assert_eq!(flow, Ok(Flow::Done));
        let (flow, _) = r.call(
            &mut p,
            10,
            op::NSEM_OPEN,
            &with_cred(&[O_CREAT, 0o600, 1]),
            b"/s",
            None,
        );
        assert_eq!(flow, Ok(Flow::Done));
        let stat = |r: &mut Run, p: &mut Pipes| {
            r.ok(p, op::SHM_CTL, &with_cred(&[id, IPC_STAT]), b"").words[13]
        };
        assert_eq!(stat(&mut r, &mut p), 1);
        assert!(p.ipc_inherit_room(10));
        p.ipc_inherit(10, 11);
        assert_eq!(stat(&mut r, &mut p), 2, "the child is counted");
        // The child detaches: it had the hold.
        let (flow, _) = r.call(&mut p, 11, op::SHM_DT, &with_cred(&[id]), b"", None);
        assert_eq!(flow, Ok(Flow::Done));
        assert_eq!(stat(&mut r, &mut p), 1);
        // An exec lets go of the image's holds, in steps.
        assert!(p.ipc_exec(10));
        assert!(p.ipc_gone(11));
        let mut w = Wakes::default();
        while p.ipc_step(&mut w) {}
        assert_eq!(stat(&mut r, &mut p), 0);
        assert!(p.ipc.sems.iter().any(|s| s.live && s.opens == 0));
    }

    #[test]
    fn a_child_is_refused_when_the_holds_have_no_room() {
        let (mut p, mut r) = (pipes(), Run::new());
        let id = r
            .ok(
                &mut p,
                op::SHM_GET,
                &with_cred(&[0, 4096, 0o600, nonce()]),
                b"",
            )
            .words[0];
        for label in 100..100 + HOLD_MAX as u64 {
            let (flow, _) = r.call(&mut p, label, op::SHM_AT, &with_cred(&[id, 0]), b"", None);
            assert_eq!(flow, Ok(Flow::Done));
        }
        assert!(!p.ipc_inherit_room(100), "no hold is free for a copy");
    }

    #[test]
    fn a_segment_freed_by_the_end_of_its_holder_leaves_a_job_and_a_notice() {
        let (mut p, mut r) = (pipes(), Run::new());
        let out = r.ok(
            &mut p,
            op::SHM_GET,
            &with_cred(&[0, 4096, 0o600, nonce()]),
            b"",
        );
        let (id, serial) = (out.words[0], out.words[1]);
        let (flow, _) = r.call(&mut p, 77, op::SHM_AT, &with_cred(&[id, 0]), b"", None);
        assert_eq!(flow, Ok(Flow::Done));
        let rm = r.ok(&mut p, op::SHM_CTL, &with_cred(&[id, IPC_RMID]), b"");
        assert_eq!((rm.words[0], rm.words[2]), (0, 0), "attached: it stays");
        assert!(!p.ipc.jobs_left() && !p.ipc_notify_pending());
        // The attaching process is killed: its hold goes in a step, and the
        // file of the segment is to go whoever asks next.
        assert!(p.ipc_gone(77));
        let mut w = Wakes::default();
        while p.ipc_step(&mut w) {}
        assert!(p.ipc.jobs_left());
        assert!(
            p.ipc_notify_pending(),
            "nobody called: the file service is to be told"
        );
        // The place of the freed segment is not given to a new one until the
        // file service has taken the job of its file.
        let busy = (0..SEGS).filter(|&g| p.ipc.busy_segs & 1 << g != 0).count();
        assert_eq!(busy, 1);
        let (jobs, more) = p.ipc_take_jobs();
        assert_eq!(jobs, [Some(Job::Remove { serial })]);
        assert!(!more);
        assert_eq!(p.ipc.busy_segs, 0);
        // No other caller, whatever its uid, is told of a file to remove.
        r.who.uid = 2000;
        let other = r.ok(
            &mut p,
            op::SHM_GET,
            &with_cred(&[0, 4096, 0o600, nonce()]),
            b"",
        );
        assert_eq!(other.words[3], 0);
    }

    #[test]
    fn a_new_owner_of_a_segment_is_a_job_for_its_file_and_the_last_job_of_a_file_stands() {
        let (mut p, mut r) = (pipes(), Run::new());
        let out = r.ok(
            &mut p,
            op::SHM_GET,
            &with_cred(&[0, 4096, 0o600, nonce()]),
            b"",
        );
        let (id, serial) = (out.words[0], out.words[1]);
        let set = |uid: u64, mode: u64| with_cred(&[id, IPC_SET, 0, uid, 200, mode]);
        r.ok(&mut p, op::SHM_CTL, &set(2000, 0o640), b"");
        r.ok(&mut p, op::SHM_CTL, &set(3000, 0o660), b"");
        let (jobs, more) = p.ipc_take_jobs();
        assert_eq!(
            jobs,
            [Some(Job::Own {
                serial,
                uid: 3000,
                gid: 200,
                mode: 0o660
            })]
        );
        assert!(!more);
        // A refused change makes no job.
        r.who.uid = 4000;
        assert_eq!(r.err(&mut p, op::SHM_CTL, &set(4000, 0o666), b""), 1);
        assert!(!p.ipc.jobs_left());
        // Removed, the segment's file is removed and a change before it goes.
        r.who = WHO;
        r.ok(&mut p, op::SHM_CTL, &set(2000, 0o600), b"");
        let rm = r.ok(&mut p, op::SHM_CTL, &with_cred(&[id, IPC_RMID]), b"");
        assert_eq!((rm.words[0], rm.words[1]), (1, 0));
        let (jobs, _) = p.ipc_take_jobs();
        assert_eq!(jobs, [Some(Job::Remove { serial })]);
    }

    #[test]
    fn a_place_of_a_segment_waits_for_the_removal_of_its_file_to_be_taken() {
        let (mut p, mut r) = (pipes(), Run::new());
        let mut ids = Vec::new();
        for _ in 0..SEGS {
            let out = r.ok(
                &mut p,
                op::SHM_GET,
                &with_cred(&[0, 4096, 0o600, nonce()]),
                b"",
            );
            ids.push(out.words[0]);
        }
        for id in &ids {
            r.ok(&mut p, op::SHM_CTL, &with_cred(&[*id, IPC_RMID]), b"");
        }
        // Nothing lives, but every place has a file to go: no new segment
        // (and no job is dropped).
        let new = with_cred(&[0, 4096, 0o600, nonce()]);
        assert_eq!(r.err(&mut p, op::SHM_GET, &new, b""), 28);
        let (jobs, more) = p.ipc_take_jobs();
        assert!(jobs[0].is_some() && more);
        let new = with_cred(&[0, 4096, 0o600, nonce()]);
        r.ok(&mut p, op::SHM_GET, &new, b"");
    }

    #[test]
    fn jobs_come_a_few_at_a_call_and_the_queue_is_bounded() {
        let mut ipc = Box::new(Ipc::new());
        for n in 1..=SEGS as u64 {
            ipc.job_own(n, 1, 1, 0o600);
        }
        // Changes first; a removal of a file takes its change away.
        ipc.job_remove(2, 3);
        for slot in [0, 1, 3, 4, 5, 6, 7] {
            ipc.job_remove(slot, 100 + slot as u64);
        }
        let mut seen = 0;
        let mut calls = 0;
        loop {
            let (jobs, more) = ipc.take_jobs();
            seen += jobs.iter().flatten().count();
            calls += 1;
            if !more {
                break;
            }
        }
        // 7 changes (the file 3 went), and the 8 removals: none is dropped.
        assert_eq!(seen, SEGS - 1 + SEGS);
        assert_eq!(calls, seen.div_ceil(proto_pipe::jobs::JOBS_MAX));
    }

    #[test]
    fn the_counted_waits_are_found_by_the_number_of_their_operation() {
        let mut ipc = Box::new(Ipc::new());
        let key = (7u64 << 32) | 5;
        ipc.note_wait(3, key, QUEUE_BASE, Block::Recv);
        assert_eq!(ipc.counted, 1);
        // Another label with the same place finds nothing to take away.
        let mut wakes = Wakes::default();
        ipc.wait_done(4, key, &mut wakes);
        assert_eq!(ipc.counted, 1);
        ipc.wait_done(3, key, &mut wakes);
        assert_eq!(ipc.counted, 0);
        ipc.note_wait(3, (1 << 32) | 9, QUEUE_BASE, Block::Recv);
        ipc.note_wait(3, (1 << 32) | 10, QUEUE_BASE, Block::Recv);
        ipc.note_wait(8, (1 << 32) | 11, QUEUE_BASE, Block::Recv);
        ipc.forget(3);
        assert_eq!(ipc.counted, 1);
        // A key that names no place is ignored.
        ipc.note_wait(3, 0, QUEUE_BASE, Block::Recv);
        ipc.note_wait(3, (1 << 32) | 100_000, QUEUE_BASE, Block::Recv);
        assert_eq!(ipc.counted, 1);
    }

    #[test]
    fn the_name_of_a_segment_file_is_the_creators_number_and_a_used_one_is_refused() {
        let (mut p, mut r) = (pipes(), Run::new());
        let w = |n: u64| with_cred(&[0, 4096, 0o600, n]);
        assert_eq!(r.err(&mut p, op::SHM_GET, &w(0), b""), 22);
        let out = r.ok(&mut p, op::SHM_GET, &w(0xabcdef), b"");
        assert_eq!(out.words[1], 0xabcdef);
        assert_eq!(r.err(&mut p, op::SHM_GET, &w(0xabcdef), b""), 17);
        // The answers of an attach name who may own the file.
        let at = r.ok(&mut p, op::SHM_AT, &with_cred(&[out.words[0], 0]), b"");
        assert_eq!(
            (at.words[0], at.words[1], at.words[2], at.words[3]),
            (0xabcdef, 4096, 1000, 1000)
        );
        let st = r.ok(
            &mut p,
            op::SHM_CTL,
            &with_cred(&[out.words[0], IPC_STAT]),
            b"",
        );
        assert_eq!(st.words[14], 0xabcdef);
    }
}
