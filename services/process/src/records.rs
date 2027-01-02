// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The records of the process service (spec 2, section 3.1): RECORDS of
//! them at most, each in an index with a generation, so that a label the
//! service gave (proto_process::Label) finds its record in O(1) and a
//! label of a gone generation finds nothing. A record comes with its
//! process, which the service creates (Create), and goes only with the
//! notification of the process's end, whose place carries the record's
//! exit label: a copy of its session that outlives the process keeps
//! nothing. A record that Spawn made is a child of the record that asked
//! for it, CHILDREN_MAX children of one record at a time, linked by their
//! indices so that a child that goes leaves its parent in O(1). A child
//! whose process ended is a zombie with its end until its parent's wait
//! takes it (`reap`); the children of a record whose process ended get the
//! service, PID 1, for their parent, and their zombies go at once
//! (CHILDREN_MAX steps). `P` is what the service keeps of the record's
//! process: its handle.
//!
//! A process group and a session are numbers, the PID of the process that
//! made them, and live in the place of that PID's index (`Numbers`): how
//! many records are in the group (zombies too), how many of those have a
//! parent in another group of their session (the group is an orphan when
//! none has, XBD 3.247), and how many records are in the session. A place
//! is free when it has no record and no member of either; a place whose
//! record went while a group or a session still carries its number is
//! held, and its index and generation are not given again (XBD 4.17:
//! neither a PID nor a group's number is reused while the group lives).

use crate::placing::MAX_CPUS;
use proto_process::{
    Create, Credentials, End, INIT_PID, Label, Place, RECORDS, SPAWN_SETPGROUP, SPAWN_SETSID,
    Selector, WCONTINUED, WEXITED, WSTOPPED, WaitResult,
};

/// The record init's table names for the program that reads the traces (`traced`, #952).
pub const TRACE_RECORD: &[u8] = b"traced";

/// Whether a record may ask for the serials of the processes (SERIALS, feature `trace` of the
/// service): one with the effective user 0, and the record of init's table named `traced`, which
/// holds the resource `trace` and runs as nobody. A record of init's table is the root of its own
/// expenditure (`root_pid` is its own PID), which a record that Spawn made never is: it takes its
/// parent's, so a user program that names its child `traced` gets nothing. The serials come in the
/// order the processes were made, which tells the asker how many processes the system made before
/// its own.
pub fn may_ask_serials(
    credentials: &Credentials,
    own_pid: u32,
    root_pid: u32,
    name: &[u8; proto_process::NAME_LEN],
) -> bool {
    let len = name.iter().position(|&b| b == 0).unwrap_or(name.len());
    credentials.words()[1] == 0 || (root_pid == own_pid && &name[..len] == TRACE_RECORD)
}

/// The children of one record at most, its zombies among them, until
/// RLIMIT_NPROC (5b design, question 3): Spawn past them is EAGAIN. The
/// probe of POSIX processes reaches it with children from files (5c).
pub const CHILDREN_MAX: u32 = 32;
/// The records the processes of one real user ID other than 0 hold at most (#719), zombies and
/// records being loaded among them: the value of `{CHILD_MAX}`.
pub const USER_PROCESSES: usize = 160;
/// The free records a user other than 0 never takes: they are for user 0.
pub const RECORD_RESERVE: usize = 48;

/// Where a record is in its life.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Created; one of the service's threads loads its program.
    Loading,
    /// Loaded and started.
    Alive,
    /// Its process ended so; the record waits for its parent's wait.
    Zombie(End),
}

/// The mark of a grant of quota a record carries (K5): the number of the
/// grant, the generations of `fork` below the program the grant names, and
/// whether the record holds a place of the grant. Only the service sets it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mark {
    pub grant: u8,
    pub depth: u8,
    pub holds: bool,
}

/// What became of a record whose process ended (`exited`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    /// A zombie, until the wait of the parent in `parent` takes it.
    Zombie { parent: usize },
    /// Gone at once: it had no parent but PID 1.
    Reaped,
}

/// The children of a record whose process ended that live on, now the
/// service's: their pages get PPID 1.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Orphans {
    indices: [u16; CHILDREN_MAX as usize],
    len: usize,
}

impl Orphans {
    pub fn as_slice(&self) -> &[u16] {
        &self.indices[..self.len]
    }
}

/// The ceiling of a new process of the credentials `c`: the limit of its line of
/// descent for one whose real, effective or saved user ID is 0, and the level of
/// the ordinary programs for another, so that no program of such a user gets a
/// level above theirs from the kernel (stafeto#1937). A record init's table made
/// for such a user has the table's `grant` for its own exec. Groups play no part.
pub fn ceiling_for(c: Credentials, limit: u8, grant: u8) -> u8 {
    // Deliberate breakage (`cargo xtask posix-procs ceiling-break`): every user
    // has the limit.
    if cfg!(feature = "break-user-ceiling") || c.uid == 0 || c.euid == 0 || c.suid == 0 {
        limit
    } else if grant != 0 {
        grant.min(limit)
    } else {
        limit.min(levels::ORDINARY)
    }
}

pub struct Record<P> {
    /// Its process, which the service created and calls with later.
    pub process: P,
    pub label: Label,
    /// The PID of its parent: INIT_PID for a record of init's table and
    /// for an orphan.
    pub parent: u32,
    pub credentials: Credentials,
    pub groups: proto_process::Groups,
    pub limits: proto_process::ResourceLimits,
    /// RLIMIT_MEMLOCK (`proto_process::MEMLOCK`): its parent's at birth, kept
    /// through exec.
    pub memlock: proto_process::Limit,
    pub root: proto_process::ExpenditureRoot,
    pub state: State,
    /// Suspension is independent of image loading and process lifetime.
    pub stopped: Option<u8>,
    /// The next image of the record stands before its first instruction
    /// (`Method::StopAtImage`).
    pub stop_at_image: bool,
    pub stop_epoch: u64,
    pub cont_epoch: u64,
    stop_report: Option<u8>,
    cont_report: bool,
    first_ready: Option<u16>,
    ready_previous: Option<u16>,
    ready_next: Option<u16>,
    ready: bool,
    /// The ceiling of its process.
    pub ceiling: u8,
    /// The most any process of the record and of its descendants gets: the
    /// ceiling init's table gave, cut for a child that starts below its
    /// parent's top (`ceiling_for`).
    pub limit: u8,
    /// The ceiling init's table gave a record of a user other than 0, which the
    /// record's own exec keeps; 0 for every other record.
    pub grant: u8,
    /// The ceiling of the new process of an exec that loads.
    pub next_ceiling: u8,
    /// The level a thread of its process with no budget works at most
    /// (process_create x2), 0 for the ceiling: that of its Create, and that
    /// of its parent up to its own ceiling for a child of fork or spawn.
    /// Exec keeps it.
    pub free: u8,
    /// The base level of its process: the priority of its first thread at
    /// the start (the ceiling until the service sets it). The service gives it
    /// to `jobs::end_process`, which names the level 1 to the kernel
    /// (`orders::level`): the teardown stages all run at the ceiling, since
    /// the kernel's R is at least the priority of the exit notification
    /// (`set_exit`), and `exit_place` puts that at the ceiling. The reaper is
    /// given it with an image object and closes the object at its own level.
    pub level: u8,
    /// The quota and the room for handles of its process, which a child
    /// it spawns from a file gets too (5c).
    pub quota: u64,
    pub handle_limit: u32,
    /// The quota of its process, which is `quota` unless it is a child of
    /// fork that does not pay for the image of its parent (spec 2, 3.12.2).
    pub process_quota: u64,
    /// The mark of a grant of quota (spec 2, 3.12.2, K5), if its process
    /// descends from a program a grant names.
    pub mark: Option<Mark>,
    /// The pages of the code and the read-only data of its image that its
    /// process pays for, which a child of fork shares and does not pay for.
    pub image_pages: u32,
    /// The image number of its process: IMAGE, then that of each exec
    /// that committed (5c). Its session, exit place and identity carry it.
    pub image: u32,
    /// The last image number an exec of the record took, committed or
    /// not: the next exec takes one more, so no number names two attempts.
    pub tried: u32,
    /// Exact successful loader ticket of the current image, retained after Take.
    pub committed_loader_ticket: u64,
    #[cfg(feature = "image-probe")]
    pub image_probe: crate::image_probe::Observation,
    /// Its process group and session: those of its parent, or its own PID
    /// for a record of init's table.
    pub pgid: u32,
    pub sid: u32,
    pub ctty: Option<(u32, u64)>,
    /// The name `ps` shows: the last component of the path of its program
    /// (SpawnStart, ExecCommit), its parent's until then.
    pub name: [u8; proto_process::NAME_LEN],
    /// The serial the kernel gave to its process (feature `trace`, #952), 0 for none.
    #[cfg(feature = "trace")]
    pub serial: u32,
    /// The name of the exec that ExecStart began.
    pub next_name: [u8; proto_process::NAME_LEN],
    /// The nice value (setpriority), -20 to 19: its parent's at birth.
    pub nice: i8,
    /// The counter ticks the images before the last exec ran, and those its
    /// children that were waited for ran, theirs included (getrusage).
    pub carried_ticks: u64,
    pub children_ticks: u64,
    /// The parts of `carried_ticks` and `children_ticks` the kernel ran
    /// (system time; the rest of each is user time).
    pub carried_kernel: u64,
    pub children_kernel: u64,
    /// The counter ticks, and the part of them in the kernel, the process of
    /// a child of fork had run when it bound its layer: the work of its
    /// loader, which its own account leaves out.
    pub base_ticks: u64,
    pub base_kernel: u64,
    /// The stop in `stopped` waits for the Take of the record's loader.
    pub deferred_stop: bool,
    /// The CPU its main thread was put on (`Processes::place`).
    pub cpu: u8,
    /// Whether `Processes::place` put its main thread on `cpu` (a record the
    /// service never placed, such as an adopted one, has no CPU of its own).
    pub placed: bool,
    /// The placement window (its start, `Processes::window_at`) whose mark
    /// the placement of the image put on `cpu` left.
    pub placed_in: u64,
    /// Its live children that `Processes::place` put on each CPU: the
    /// placement spreads the children of one parent over the CPUs. Kept by
    /// `Records::set_cpu` and `Records::exited`, with no walk over the
    /// children.
    pub kin: [u8; MAX_CPUS],
    /// The CPUs its process runs on (kernel spec 8, process_create x8):
    /// the record of init's table for a process init knows, and the
    /// parent's for a child of fork or spawn; exec keeps it. Every process
    /// the service makes gets it explicitly, so that it stays inside it.
    pub cpus: u64,
    /// The index of its parent's record while the parent lives.
    pub parent_index: Option<u16>,
    /// Whether it counts in `Numbers::links` of its group: its parent is
    /// in another group of its session.
    linked: bool,
    /// Whether its process ran a program of its own: SpawnCommit (the
    /// child of posix_spawn starts with its file) and ExecCommit set it,
    /// ForkCommit does not ([P24-SETPGID]: EACCES for a child that did).
    pub execed: bool,
    /// Its live children, and the first of their list.
    pub children: u32,
    first_child: Option<u16>,
    /// Its neighbours in the list of its parent's children.
    previous: Option<u16>,
    next: Option<u16>,
}

pub struct Records<P> {
    records: [Option<Record<P>>; RECORDS],
    /// The last generation each index gave, 0 for none.
    generations: [u32; RECORDS],
    /// The free indices, the last freed on top.
    free: [u16; RECORDS],
    free_len: usize,
    /// Whether an index is among the free ones.
    listed: [bool; RECORDS],
    /// The group and the session each place's PID names.
    numbers: [Numbers; RECORDS],
    orphaned: crate::queue::Queue,
    /// The places each grant of quota has held (K5), kept as the marks
    /// change, so that a fork reads them without a walk of the table.
    held: [u8; proto_init::GRANTS_MAX],
}

/// What a place keeps of the group and the session its PID names.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Numbers {
    /// The records whose group it is, zombies too.
    members: u16,
    stopped: u16,
    /// Of those, the records whose parent is in another group of their
    /// session.
    links: u16,
    /// The records whose session it is.
    sessions: u16,
    /// The session of the group, while it has members.
    session: u32,
}

impl Numbers {
    const fn unused(&self) -> bool {
        self.members == 0 && self.sessions == 0
    }
}

/// Where a new record goes: with its parent, in a group of its own, in
/// the group of a PID, or in a session of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Join {
    Inherit,
    NewGroup,
    Group(u32),
    NewSession,
}

/// Why a call of groups and sessions failed: ESRCH, EPERM, EACCES.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupError {
    NoProcess,
    Permission,
    Access,
}

impl<P> Default for Records<P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P> Records<P> {
    /// The credentials effect is admitted before a generation can become terminal.
    pub fn change_credentials(
        &mut self,
        index: usize,
        operation: proto_process::Change,
        id: u32,
        generation: u64,
    ) -> Result<(), u32> {
        if generation & proto_process::GENERATION_DEAD != 0 {
            return Err(proto_process::NO_PROCESS);
        }
        if !proto_process::generation_room(generation, 1) {
            return Err(proto_process::AGAIN);
        }
        let record = self.get_mut(index).ok_or(proto_process::NO_PROCESS)?;
        let next =
            posix_credentials::change(record.credentials, operation, id).map_err(|e| match e {
                posix_credentials::Error::Invalid => proto_process::INVALID,
                posix_credentials::Error::Permission => proto_process::PERMISSION,
            })?;
        record.credentials = next;
        Ok(())
    }
    /// Validate every failure before publishing the process's new limit.
    pub fn set_limit(
        &mut self,
        index: usize,
        resource: usize,
        value: proto_process::Limit,
        generation: u64,
    ) -> Result<bool, u32> {
        if !matches!(
            resource,
            proto_process::CORE
                | proto_process::DATA
                | proto_process::FSIZE
                | proto_process::NOFILE
                | proto_process::STACK
                | proto_process::AS
                | proto_process::MEMLOCK
        ) || value.soft > value.hard
        {
            return Err(proto_process::INVALID);
        }
        if generation & proto_process::GENERATION_DEAD != 0 {
            return Err(proto_process::NO_PROCESS);
        }
        let record = self.get_mut(index).ok_or(proto_process::NO_PROCESS)?;
        if resource == proto_process::MEMLOCK {
            // No service reads it from the generation: only the layer asks.
            if value.hard > record.memlock.hard && record.credentials.euid != 0 {
                return Err(proto_process::PERMISSION);
            }
            record.memlock = value;
            return Ok(false);
        }
        let old = record.limits.values[resource];
        if value.hard > old.hard && record.credentials.euid != 0 {
            return Err(proto_process::PERMISSION);
        }
        if value == old {
            return Ok(false);
        }
        if !proto_process::generation_room(generation, 1) {
            return Err(proto_process::AGAIN);
        }
        record.limits.values[resource] = value;
        Ok(true)
    }
    /// setgroups: the superuser's (effective user ID 0) only, and a valid
    /// list. Whether the list changed (the generation of the credentials
    /// moves then).
    pub fn set_groups(
        &mut self,
        index: usize,
        groups: proto_process::Groups,
        generation: u64,
    ) -> Result<bool, u32> {
        if !groups.valid() {
            return Err(proto_process::INVALID);
        }
        if generation & proto_process::GENERATION_DEAD != 0 {
            return Err(proto_process::NO_PROCESS);
        }
        let record = self.get_mut(index).ok_or(proto_process::NO_PROCESS)?;
        if record.credentials.euid != 0 {
            return Err(proto_process::PERMISSION);
        }
        if record.groups == groups {
            return Ok(false);
        }
        if !proto_process::generation_room(generation, 1) {
            return Err(proto_process::AGAIN);
        }
        record.groups = groups;
        Ok(true)
    }
    /// What `new` makes, in place in zeroed memory (the service's `.bss`).
    ///
    /// # Safety
    /// `at` is valid for writes, exclusive and zeroed.
    #[cfg(target_os = "none")]
    pub unsafe fn initialize_at(at: *mut Self) {
        use core::ptr::addr_of_mut;
        // SAFETY: each field is in bounds and written once; the others are
        // zero in `new`.
        unsafe {
            rt::bss::fill_none(addr_of_mut!((*at).records));
            let free = addr_of_mut!((*at).free).cast::<u16>();
            for i in 0..RECORDS {
                free.add(i).write((RECORDS - 1 - i) as u16);
            }
            addr_of_mut!((*at).free_len).write(RECORDS);
            rt::bss::fill(addr_of_mut!((*at).listed), true);
        }
    }

    /// No record, every index free, index 0 on top.
    pub const fn new() -> Self {
        let mut free = [0; RECORDS];
        let mut i = 0;
        while i < RECORDS {
            free[i] = (RECORDS - 1 - i) as u16;
            i += 1;
        }
        Self {
            records: [const { None }; RECORDS],
            generations: [0; RECORDS],
            free,
            free_len: RECORDS,
            held: [0; proto_init::GRANTS_MAX],
            listed: [true; RECORDS],
            numbers: [Numbers {
                members: 0,
                stopped: 0,
                links: 0,
                sessions: 0,
                session: 0,
            }; RECORDS],
            orphaned: crate::queue::Queue::new(),
        }
    }

    /// The index of the live record that `raw` names in `place`: a
    /// session, an exit place and an identity of its present image, a
    /// loader of any (the service checks the image of its place). A copy
    /// of an old image's identity vouches for nothing after the exec.
    fn named(&self, raw: u64, place: Place) -> Option<usize> {
        let (label, got, image) = Label::parse_image(raw)?;
        let index = usize::from(label.index);
        let any_image = place == Place::Loader;
        (got == place
            && self.records[index]
                .as_ref()
                .is_some_and(|r| r.label == label && (any_image || r.image == image)))
        .then_some(index)
    }

    /// The label of the session of the record in `index`, of its present
    /// image.
    pub fn session_label(&self, index: usize) -> Option<u64> {
        let r = self.get(index)?;
        Some(r.label.raw_at(r.image))
    }

    /// `find`, and none for a zombie: the process is gone, and a session of it that another
    /// process still holds speaks for nobody. Its record goes to another process after the
    /// parent's wait, with what was queued for it.
    pub fn find_running(&self, label: u64) -> Option<usize> {
        let index = self.find(label)?;
        let zombie = matches!(self.get(index)?.state, State::Zombie(_));
        (!zombie || cfg!(feature = "break-zombie-requests")).then_some(index)
    }

    /// The index of the record whose session has `label`, if it lives.
    pub fn find(&self, label: u64) -> Option<usize> {
        self.named(label, Place::Work)
    }

    pub fn get(&self, index: usize) -> Option<&Record<P>> {
        self.records.get(index)?.as_ref()
    }

    /// The CPU the service put the main thread of the record `index` on, and
    /// None for a record it never placed (an adopted one), whose `cpu` of 0
    /// says nothing.
    pub fn placed_cpu(&self, index: usize) -> Option<usize> {
        let record = self.get(index)?;
        record.placed.then_some(usize::from(record.cpu))
    }

    /// The main thread of the live record `index` stands on `cpu` from now
    /// on: the count of the parent's children moves with it.
    pub fn set_cpu(&mut self, index: usize, cpu: u8) {
        let old = self.placed_cpu(index);
        let Some(record) = self.get_mut(index) else {
            return;
        };
        (record.cpu, record.placed) = (cpu, true);
        // A zombie has left its parent's count (`exited`).
        let parent = record
            .parent_index
            .filter(|_| !matches!(record.state, State::Zombie(_)));
        if let Some(parent) = parent.and_then(|p| self.get_mut(usize::from(p))) {
            if let Some(old) = old {
                parent.kin[old] -= 1;
            }
            parent.kin[usize::from(cpu)] += 1;
        }
    }

    /// The live placed siblings of the image of the record `index` on each
    /// CPU, the record itself left out; all zero without a parent (a record
    /// of init's table, an orphan).
    pub fn kin(&self, index: usize) -> [u8; MAX_CPUS] {
        let parent = self.get(index).and_then(|r| r.parent_index);
        let Some(parent) = parent.and_then(|p| self.get(usize::from(p))) else {
            return [0; MAX_CPUS];
        };
        let mut kin = parent.kin;
        if let Some(own) = self.placed_cpu(index) {
            kin[own] -= 1;
        }
        kin
    }

    pub fn get_mut(&mut self, index: usize) -> Option<&mut Record<P>> {
        self.records.get_mut(index)?.as_mut()
    }

    /// The places of grant `grant` held by records that still run: a
    /// zombie has given its quota back. O(1).
    pub fn places_held(&self, grant: u8) -> u32 {
        u32::from(self.held.get(usize::from(grant)).copied().unwrap_or(0))
    }

    /// The same by a walk of the table, for the tests of the counter.
    #[cfg(test)]
    fn places_held_by_walk(&self, grant: u8) -> u32 {
        self.records
            .iter()
            .flatten()
            .filter(|r| {
                r.mark.is_some_and(|m| m.holds && m.grant == grant)
                    && !matches!(r.state, State::Zombie(_))
            })
            .count() as u32
    }

    fn give_up_place(&mut self, mark: Option<Mark>) {
        if let Some(m) = mark.filter(|m| m.holds)
            && let Some(count) = self.held.get_mut(usize::from(m.grant))
        {
            *count = count.saturating_sub(1);
        }
    }

    /// The mark of the record in `index` becomes `mark` (a load committed,
    /// or a child of fork came); the places held follow.
    pub fn set_mark(&mut self, index: usize, mark: Option<Mark>) {
        let Some(record) = self.records.get_mut(index).and_then(Option::as_mut) else {
            return;
        };
        let old = core::mem::replace(&mut record.mark, mark);
        let alive = !matches!(record.state, State::Zombie(_));
        if alive {
            self.give_up_place(old);
            if let Some(m) = mark.filter(|m| m.holds)
                && let Some(count) = self.held.get_mut(usize::from(m.grant))
            {
                *count = count.saturating_add(1);
            }
        }
    }

    /// The unavailable places: records, live group/session numbers and
    /// permanently retired indices whose label generation is exhausted.
    pub fn count(&self) -> usize {
        RECORDS - self.free_len
    }

    /// The label the next record gets: the free index on top, one
    /// generation on. None with every record taken (FULL).
    pub fn next_label(&self) -> Option<Label> {
        let index = *self.free[..self.free_len].last()?;
        Some(Label {
            index,
            generation: Label::next_generation(self.generations[usize::from(index)])?,
        })
    }

    /// Retire one free index whose credentials generation cannot admit a load.
    /// A later request considers the next index; this refusal remains O(1).
    pub fn retire_next(&mut self, label: Label) {
        assert_eq!(self.next_label(), Some(label));
        let index = usize::from(label.index);
        self.free_len -= 1;
        self.listed[index] = false;
        self.generations[index] = proto_process::GENERATION_MAX;
    }

    /// Whether the record in `index` may have another child.
    pub fn may_spawn(&self, index: usize) -> bool {
        self.get(index).is_some_and(|r| r.children < CHILDREN_MAX)
    }

    /// Whether a fork or a spawn of the record in `index` may make one more record: always for
    /// real user ID 0, else while RECORD_RESERVE records stay free beside it and its real user
    /// ID holds fewer than USER_PROCESSES. A change of real user ID moves a record to the new
    /// count with no check. One walk of the RECORDS records.
    pub fn user_room(&self, index: usize) -> bool {
        let Some(caller) = self.get(index) else {
            return false;
        };
        let uid = caller.credentials.uid;
        // Deliberate breakage (`cargo xtask posix-procs user-records-break`): no share of
        // records, so one user takes the whole table.
        if uid == 0 || cfg!(feature = "break-user-records") {
            return true;
        }
        self.free_len > RECORD_RESERVE
            && self
                .records
                .iter()
                .flatten()
                .filter(|r| r.credentials.uid == uid)
                .count()
                < USER_PROCESSES
    }

    /// A record of `process`, LOADING, with the label `next_label` gave,
    /// which the caller made its exit place and session with: a child of
    /// the live record in `parent`, which counts it, in the group and
    /// session `join` says (`joining`), or of PID 1 with a group and a
    /// session of its own. O(1).
    ///
    /// # Panics
    /// When `label` is not that of `next_label`, `parent` holds no record
    /// that may have another child (`may_spawn`), or `join` names a group
    /// `joining` did not give.
    pub fn insert(
        &mut self,
        label: Label,
        process: P,
        parent: Option<usize>,
        credentials: Credentials,
        ceiling: u8,
        join: Join,
    ) -> usize {
        assert_eq!(
            self.next_label(),
            Some(label),
            "the label of the next record"
        );
        let i = usize::from(label.index);
        let own = label.pid();
        let (pid, first, (pgid, sid)) = match parent {
            Some(p) => {
                assert!(self.may_spawn(p), "a parent with room for a child");
                let parent = self.records[p].as_mut().expect("a live parent");
                parent.children += 1;
                let first = parent.first_child.replace(i as u16);
                let (pg, sid) = (parent.pgid, parent.sid);
                let group = match join {
                    Join::Inherit => (pg, sid),
                    Join::NewGroup => (own, sid),
                    Join::Group(g) => (g, sid),
                    Join::NewSession => (own, own),
                };
                (parent.label.pid(), first, group)
            }
            None => (INIT_PID, None, (own, own)),
        };
        if let Some(f) = first {
            self.records[usize::from(f)]
                .as_mut()
                .expect("a child")
                .previous = Some(i as u16);
        }
        self.free_len -= 1;
        self.listed[i] = false;
        self.generations[i] = label.generation;
        let linked = parent.is_some_and(|p| self.separates(p, pgid, sid));
        let groups = parent.map_or(proto_process::Groups::EMPTY, |p| {
            self.records[p].as_ref().unwrap().groups
        });
        let limits = parent.map_or(proto_process::ResourceLimits::initial(0), |p| {
            self.records[p].as_ref().unwrap().limits
        });
        let root = parent.map_or(
            proto_process::ExpenditureRoot {
                pid: label.pid(),
                generation: label.generation,
            },
            |p| self.records[p].as_ref().unwrap().root,
        );
        self.records[i] = Some(Record {
            process,
            label,
            parent: pid,
            credentials,
            groups,
            limits,
            root,
            state: State::Loading,
            stopped: None,
            stop_at_image: false,
            stop_epoch: 0,
            cont_epoch: 0,
            stop_report: None,
            cont_report: false,
            first_ready: None,
            ready_previous: None,
            ready_next: None,
            ready: false,
            ceiling,
            limit: ceiling,
            grant: 0,
            next_ceiling: ceiling,
            free: 0,
            level: ceiling,
            quota: 0,
            handle_limit: 0,
            process_quota: 0,
            mark: None,
            image_pages: 0,
            image: proto_process::IMAGE,
            tried: proto_process::IMAGE,
            committed_loader_ticket: 0,
            #[cfg(feature = "image-probe")]
            image_probe: crate::image_probe::Observation::default(),
            pgid,
            sid,
            ctty: None,
            name: parent.map_or([0; proto_process::NAME_LEN], |p| {
                self.records[p].as_ref().unwrap().name
            }),
            next_name: [0; proto_process::NAME_LEN],
            #[cfg(feature = "trace")]
            serial: 0,
            memlock: parent.map_or(
                proto_process::Limit {
                    soft: u64::MAX,
                    hard: u64::MAX,
                },
                |p| self.records[p].as_ref().unwrap().memlock,
            ),
            nice: parent.map_or(0, |p| self.records[p].as_ref().unwrap().nice),
            carried_ticks: 0,
            cpu: 0,
            placed: false,
            placed_in: 0,
            kin: [0; MAX_CPUS],
            cpus: parent.map_or(0, |p| self.records[p].as_ref().unwrap().cpus),
            children_ticks: 0,
            carried_kernel: 0,
            children_kernel: 0,
            base_ticks: 0,
            base_kernel: 0,
            deferred_stop: false,
            parent_index: parent.map(|p| p as u16),
            linked,
            execed: false,
            children: 0,
            first_child: None,
            previous: None,
            next: first,
        });
        self.enter(pgid, sid, linked);
        i
    }

    /// Whether the record in `parent` is in another group than `pgid` and
    /// in the session `sid`: a child there in `pgid` is linked to it.
    fn separates(&self, parent: usize, pgid: u32, sid: u32) -> bool {
        self.records[parent]
            .as_ref()
            .is_some_and(|p| p.pgid != pgid && p.sid == sid)
    }

    /// The place of the group or session numbered `number`, while it has
    /// one: the index of the PID and the generation fit the place.
    fn place_of(&self, number: u32) -> Option<usize> {
        let index = (number % RECORDS as u32) as usize;
        (number / RECORDS as u32 != 0 && self.generations[index] == number / RECORDS as u32)
            .then_some(index)
    }

    /// A record joins group `pgid` and session `sid`, linked or not.
    fn enter(&mut self, pgid: u32, sid: u32, linked: bool) {
        let group = self.place_of(pgid).expect("a group with a place");
        let session = self.place_of(sid).expect("a session with a place");
        let g = &mut self.numbers[group];
        if g.members == 0 {
            g.session = sid;
        }
        g.members += 1;
        g.links += u16::from(linked);
        self.numbers[session].sessions += 1;
    }

    /// A record leaves group `pgid` and session `sid`, linked or not; a
    /// place that nothing holds any more is free.
    fn leave(&mut self, pgid: u32, sid: u32, linked: bool) {
        let group = self.place_of(pgid).expect("a group with a place");
        let session = self.place_of(sid).expect("a session with a place");
        let g = &mut self.numbers[group];
        g.members -= 1;
        g.links -= u16::from(linked);
        self.mark_orphan(group, linked);
        self.numbers[session].sessions -= 1;
        self.settle(group);
        self.settle(session);
    }

    /// The place in `index` goes to the free ones when no record is in it
    /// and no group or session carries its number.
    fn settle(&mut self, index: usize) {
        if self.records[index].is_none() && self.numbers[index].unused() && !self.listed[index] {
            self.orphaned.remove(index);
            if Label::next_generation(self.generations[index]).is_none() {
                return;
            }
            self.listed[index] = true;
            self.free[self.free_len] = index as u16;
            self.free_len += 1;
        }
    }

    /// Where a child of the record in `parent` goes that Spawn gave
    /// `flags` (SPAWN_SETPGROUP, SPAWN_SETSID) and `pgroup`, and will have
    /// the PID `own`: a group of its own for SETPGROUP with 0 or `own`,
    /// that of an existing group of the parent's session; its own session
    /// for SETSID. Both flags fail as setpgid of a session leader does:
    /// the order is setsid, then setpgid. None where setpgid says EPERM.
    pub fn joining(&self, parent: usize, flags: u32, pgroup: u32, own: u32) -> Option<Join> {
        let sid = self.get(parent)?.sid;
        if flags & SPAWN_SETSID != 0 {
            return (flags & SPAWN_SETPGROUP == 0).then_some(Join::NewSession);
        }
        if flags & SPAWN_SETPGROUP == 0 {
            return Some(Join::Inherit);
        }
        if pgroup == 0 || pgroup == own {
            return Some(Join::NewGroup);
        }
        let place = self.place_of(pgroup)?;
        let group = &self.numbers[place];
        (group.members > 0 && group.session == sid).then_some(Join::Group(pgroup))
    }

    /// The members of group `pgid`, 0 for a group nobody is in.
    pub fn members(&self, pgid: u32) -> usize {
        self.place_of(pgid)
            .map_or(0, |p| usize::from(self.numbers[p].members))
    }

    /// Whether group `pgid` is an orphan (XBD 3.247: no member has a
    /// parent in another group of the group's session); None for a group
    /// nobody is in. O(1).
    pub fn orphaned(&self, pgid: u32) -> Option<bool> {
        let group = &self.numbers[self.place_of(pgid)?];
        (group.members > 0).then_some(group.links == 0)
    }

    /// Whether the PID `number` still names a group or a session, or a
    /// record: its index and generation are not given again.
    pub fn held(&self, number: u32) -> bool {
        self.place_of(number)
            .is_some_and(|p| self.records[p].is_some() || !self.numbers[p].unused())
    }

    /// The session of group `pgid`, while it has members.
    pub fn session_of(&self, pgid: u32) -> Option<u32> {
        let group = &self.numbers[self.place_of(pgid)?];
        (group.members > 0).then_some(group.session)
    }

    /// The record that `pid` names for a call of `caller`: the caller for
    /// 0, otherwise a record that is no LOADING one, whose PID its parent
    /// does not know yet.
    fn target(&self, caller: usize, pid: u32) -> Option<usize> {
        if pid == 0 {
            return Some(caller);
        }
        self.find_pid(pid).filter(|&t| {
            self.records[t]
                .as_ref()
                .is_some_and(|r| r.state != State::Loading)
        })
    }

    /// getpgid of `pid` (0 for the caller's): a zombie keeps its group.
    pub fn pgid_of(&self, caller: usize, pid: u32) -> Option<u32> {
        Some(self.records[self.target(caller, pid)?].as_ref()?.pgid)
    }

    /// getsid of `pid` (0 for the caller's).
    pub fn sid_of(&self, caller: usize, pid: u32) -> Option<u32> {
        Some(self.records[self.target(caller, pid)?].as_ref()?.sid)
    }

    /// setpgid ([P24-SETPGID]) for the record in `caller`: `pid` is the
    /// caller or one of its children, a zombie among them (ESRCH
    /// otherwise; 0 is the caller), `pgid` 0 means the target's own PID. A
    /// child that ran a program of its own (`execed`: posix_spawn or exec)
    /// is EACCES, one of another session or a leader of its session EPERM;
    /// a child of fork otherwise moves as the caller does. The target,
    /// unless it leads its session (EPERM), joins the group `pgid` of the
    /// caller's session, which is the target's own, new or not (EPERM for
    /// any other group of another session or none). The links of the
    /// target and of its children are counted anew: CHILDREN_MAX steps.
    /// A child that execed in another session gets EACCES: POSIX gives the
    /// errors no order, and Linux checks the session first (EPERM).
    pub fn set_pgid(&mut self, caller: usize, pid: u32, pgid: u32) -> Result<(), GroupError> {
        let me = self.records[caller].as_ref().expect("the caller");
        let (own, sid) = (me.label.pid(), me.sid);
        let target = if pid != 0 && pid != own {
            let child = self
                .target(caller, pid)
                .filter(|&t| {
                    self.records[t]
                        .as_ref()
                        .is_some_and(|r| r.parent_index == Some(caller as u16))
                })
                .ok_or(GroupError::NoProcess)?;
            let r = self.records[child].as_ref().expect("a child");
            if r.execed {
                return Err(GroupError::Access);
            }
            if r.sid != sid {
                return Err(GroupError::Permission);
            }
            child
        } else {
            caller
        };
        let record = self.records[target].as_ref().expect("the target");
        let (pid, current) = (record.label.pid(), record.pgid);
        if record.sid == pid {
            return Err(GroupError::Permission);
        }
        let pgid = if pgid == 0 { pid } else { pgid };
        if pgid != pid && self.session_of(pgid) != Some(sid) {
            return Err(GroupError::Permission);
        }
        if current != pgid {
            self.regroup(target, pgid, sid);
        }
        Ok(())
    }

    /// setsid ([P24-SETSID]) for the record in `caller`: a session and a
    /// group of its own PID, which it returns; EPERM when a group already
    /// has that number, that is when the caller leads one.
    pub fn set_sid(&mut self, caller: usize) -> Result<u32, GroupError> {
        let own = self.records[caller]
            .as_ref()
            .expect("the caller")
            .label
            .pid();
        if self.members(own) > 0 {
            return Err(GroupError::Permission);
        }
        self.records[caller].as_mut().expect("caller").ctty = None;
        self.regroup(caller, own, own);
        Ok(own)
    }

    /// The record in `index` moves to group `pgid` of session `sid`: the
    /// numbers of both places follow, and so do the links of the record
    /// and of its children, which count a parent in another group of
    /// their session. CHILDREN_MAX steps.
    fn regroup(&mut self, index: usize, pgid: u32, sid: u32) {
        let record = self.records[index].as_ref().expect("a record");
        let (old_pgid, old_sid, was) = (record.pgid, record.sid, record.linked);
        let linked = record
            .parent_index
            .is_some_and(|p| self.separates(usize::from(p), pgid, sid));
        let stopped = record.stopped.is_some();
        self.enter(pgid, sid, linked);
        if stopped {
            let old = self.place_of(old_pgid).expect("the old group");
            let new = self.place_of(pgid).expect("the new group");
            self.numbers[old].stopped -= 1;
            self.numbers[new].stopped += 1;
        }
        let record = self.records[index].as_mut().expect("a record");
        (record.pgid, record.sid, record.linked) = (pgid, sid, linked);
        let mut child = record.first_child;
        self.leave(old_pgid, old_sid, was);
        while let Some(c) = child {
            let c = usize::from(c);
            let (c_pgid, c_sid, c_linked, next) = {
                let r = self.records[c].as_ref().expect("a child");
                (r.pgid, r.sid, r.linked, r.next)
            };
            let now = self.separates(index, c_pgid, c_sid)
                && !matches!(
                    self.records[c].as_ref().map(|r| r.state),
                    Some(State::Zombie(_))
                );
            if now != c_linked {
                let place = self.place_of(c_pgid).expect("a group with a place");
                let links = &mut self.numbers[place].links;
                *links = if now { *links + 1 } else { *links - 1 };
                self.records[c].as_mut().expect("a child").linked = now;
                self.mark_orphan(place, c_linked && !now);
            }
            child = next;
        }
    }

    /// The live children of the record in `index`, by their indices.
    pub fn children(&self, index: usize) -> impl Iterator<Item = usize> + '_ {
        let first = self.get(index).and_then(|r| r.first_child);
        core::iter::successors(first, |&c| self.records[usize::from(c)].as_ref()?.next)
            .map(usize::from)
    }

    /// The index of the record whose identity session has `label`, while
    /// the record is in the table (a zombie too: it answers who it was).
    pub fn find_identity(&self, label: u64) -> Option<usize> {
        self.named(label, Place::Identity)
    }

    /// The index of the record whose loader's session or identity has
    /// `label`, while the record is in the table.
    pub fn find_loader(&self, label: u64) -> Option<usize> {
        self.named(label, Place::Loader)
    }

    /// The index of the record whose exit place of any image has `label`
    /// and that image, while its process lives (an exec's old process or
    /// new one, 5c). O(1).
    pub fn find_exit_any(&self, label: u64) -> Option<(usize, u32)> {
        let (named, place, image) = Label::parse_image(label)?;
        let index = usize::from(named.index);
        let record = self.records[index].as_ref()?;
        (place == Place::Exit && record.label == named && !matches!(record.state, State::Zombie(_)))
            .then_some((index, image))
    }

    /// The index of the record whose exit place has `label`, while its
    /// process lives: a label of another place, of a gone generation, of
    /// no record or of a zombie names none. O(1).
    pub fn find_exit(&self, label: u64) -> Option<usize> {
        let index = self.named(label, Place::Exit)?;
        (!matches!(self.records[index].as_ref()?.state, State::Zombie(_))).then_some(index)
    }

    /// The index of the record of `pid`, a zombie or not. O(1).
    pub fn find_pid(&self, pid: u32) -> Option<usize> {
        let index = (pid % RECORDS as u32) as u16;
        let label = Label {
            index,
            generation: pid / RECORDS as u32,
        };
        self.records[usize::from(index)]
            .as_ref()
            .is_some_and(|r| r.label == label)
            .then_some(usize::from(index))
    }

    /// The process of the record in `index` ended with `end` (the
    /// notification of its exit place came, `find_exit`): its live
    /// children are the service's from now on (the returned orphans), its
    /// zombie children go; it is a zombie for its parent's wait, or goes
    /// at once without one or when it was still LOADING. CHILDREN_MAX
    /// steps.
    pub fn exited(&mut self, index: usize, end: End) -> (Exit, Orphans) {
        self.ready_remove(index);
        self.set_stopped(index, None);
        let mut orphans = Orphans::default();
        let mut child = self.records[index]
            .as_mut()
            .and_then(|r| r.first_child.take());
        while let Some(c) = child {
            self.ready_remove(usize::from(c));
            let orphan = self.records[usize::from(c)].as_mut().expect("a child");
            child = orphan.next;
            orphan.parent = INIT_PID;
            orphan.parent_index = None;
            orphan.previous = None;
            orphan.next = None;
            // The service is no member of any group: the link of the
            // child to its parent's group goes.
            let (pgid, linked) = (orphan.pgid, core::mem::take(&mut orphan.linked));
            let zombie = matches!(orphan.state, State::Zombie(_));
            self.unlink(pgid, linked);
            if zombie {
                self.free_index(usize::from(c));
            } else {
                orphans.indices[orphans.len] = c;
                orphans.len += 1;
            }
        }
        let record = self.records[index].as_mut().expect("an ended record");
        record.children = 0;
        record.kin = [0; MAX_CPUS];
        let (mark, was_zombie) = (record.mark, matches!(record.state, State::Zombie(_)));
        // It is no live child of its parent's any more.
        let counted = record.parent_index.filter(|_| record.placed && !was_zombie);
        let cpu = usize::from(record.cpu);
        if let Some(parent) = counted {
            let parent = self.records[usize::from(parent)].as_mut();
            parent.expect("a parent").kin[cpu] -= 1;
        }
        if !was_zombie {
            self.give_up_place(mark);
        }
        let record = self.records[index].as_mut().expect("an ended record");
        // A zombie is no process any more: its link to its parent's group
        // goes with its end (it stays a member of its own group).
        let (pgid, linked) = (record.pgid, core::mem::take(&mut record.linked));
        // A process that never ran was no child of its parent's to wait
        // for: its Spawn failed.
        let loaded = record.state != State::Loading;
        record.state = State::Zombie(end);
        record.committed_loader_ticket = 0;
        record.stop_report = None;
        record.cont_report = false;
        self.unlink(pgid, linked);
        self.ready_add(index);
        let record = self.records[index].as_mut().expect("an ended record");
        let exit = match record.parent_index.filter(|_| loaded) {
            Some(parent) => Exit::Zombie {
                parent: usize::from(parent),
            },
            None => {
                self.reap(index);
                Exit::Reaped
            }
        };
        (exit, orphans)
    }

    /// The zombie in `index` goes: out of its parent's list, its index on
    /// top of the free ones, its next label one generation on. O(1).
    pub fn reap(&mut self, index: usize) -> Option<Record<P>> {
        let record = self.records[index].as_ref()?;
        if !matches!(record.state, State::Zombie(_)) {
            return None;
        }
        let (previous, next, parent) = (record.previous, record.next, record.parent_index);
        self.ready_remove(index);
        match previous {
            Some(p) => {
                self.records[usize::from(p)]
                    .as_mut()
                    .expect("a sibling")
                    .next = next
            }
            None => {
                if let Some(parent) = parent.and_then(|p| self.records[usize::from(p)].as_mut()) {
                    parent.first_child = next;
                }
            }
        }
        if let Some(n) = next {
            self.records[usize::from(n)]
                .as_mut()
                .expect("a sibling")
                .previous = previous;
        }
        if let Some(parent) = parent.and_then(|p| self.records[usize::from(p)].as_mut()) {
            parent.children -= 1;
        }
        self.free_index(index)
    }

    /// A member of group `pgid` that was linked is not any more.
    fn unlink(&mut self, pgid: u32, linked: bool) {
        if linked {
            let place = self.place_of(pgid).expect("a group with a place");
            self.numbers[place].links -= 1;
            self.mark_orphan(place, true);
        }
    }

    /// The record in `index` leaves the table and its group and session;
    /// its place is free unless a group or a session carries its number.
    fn free_index(&mut self, index: usize) -> Option<Record<P>> {
        self.ready_remove(index);
        if self.get(index).is_some_and(|r| r.stopped.is_some()) {
            self.set_stopped(index, None);
        }
        let record = self.records[index].take()?;
        self.leave(record.pgid, record.sid, record.linked);
        self.settle(index);
        Some(record)
    }

    /// Whether the child in `child` is one `selector` takes: no LOADING
    /// child, whose PID its parent does not know yet.
    pub fn takes(&self, child: usize, selector: Selector) -> bool {
        self.get(child)
            .filter(|r| r.state != State::Loading)
            .is_some_and(|r| match selector {
                Selector::Pid(pid) => r.label.pid() == pid,
                Selector::Any => true,
                Selector::Group(pgid) => r.pgid == pgid,
            })
    }

    /// A link removal that makes a stopped group orphaned schedules its signals.
    fn mark_orphan(&mut self, group: usize, removed_link: bool) {
        let g = &self.numbers[group];
        if removed_link && g.links == 0 && g.stopped != 0 && g.members != 0 {
            self.orphaned.push(group);
        }
    }

    pub fn has_orphans(&self) -> bool {
        !self.orphaned.is_empty()
    }

    /// One group whose parent links disappeared, with its current PID generation.
    pub fn take_orphan(&mut self) -> Option<u32> {
        let group = self.orphaned.pop()?;
        let g = &self.numbers[group];
        (g.members != 0 && g.links == 0 && g.stopped != 0)
            .then_some(self.generations[group] * RECORDS as u32 + group as u32)
    }

    /// Change suspension and its group count without changing Loading/Alive.
    pub fn set_stopped(&mut self, index: usize, signal: Option<u8>) -> bool {
        let r = self.records[index].as_mut().expect("a record");
        let was = r.stopped.is_some();
        let now = signal.is_some();
        if was == now {
            return false;
        }
        r.stopped = signal;
        let group = r.pgid;
        let place = self.place_of(group).expect("a group");
        let count = &mut self.numbers[place].stopped;
        if now {
            *count += 1
        } else {
            *count -= 1
        }
        true
    }

    fn ready_add(&mut self, index: usize) {
        let r = self.records[index].as_ref().expect("a child");
        if r.ready || r.state == State::Loading {
            return;
        }
        let Some(parent) = r.parent_index else { return };
        let first = self.records[usize::from(parent)]
            .as_mut()
            .expect("a parent")
            .first_ready
            .replace(index as u16);
        if let Some(first) = first {
            self.records[usize::from(first)]
                .as_mut()
                .expect("a ready child")
                .ready_previous = Some(index as u16);
        }
        let r = self.records[index].as_mut().expect("a child");
        r.ready = true;
        r.ready_previous = None;
        r.ready_next = first;
    }

    fn ready_remove(&mut self, index: usize) {
        let Some(r) = self.records[index].as_mut() else {
            return;
        };
        if !core::mem::take(&mut r.ready) {
            return;
        }
        let (previous, next, parent) =
            (r.ready_previous.take(), r.ready_next.take(), r.parent_index);
        if let Some(previous) = previous {
            self.records[usize::from(previous)]
                .as_mut()
                .expect("a ready sibling")
                .ready_next = next;
        } else if let Some(parent) = parent {
            self.records[usize::from(parent)]
                .as_mut()
                .expect("a parent")
                .first_ready = next;
        }
        if let Some(next) = next {
            self.records[usize::from(next)]
                .as_mut()
                .expect("a ready sibling")
                .ready_previous = previous;
        }
    }

    /// Keep a child's stop or continuation for wait, linking it once in O(1).
    pub fn report(&mut self, index: usize, signal: Option<u8>) {
        let r = self.records[index].as_mut().expect("a child");
        if let Some(signal) = signal {
            r.stop_report = Some(signal);
            r.cont_report = false;
        } else {
            r.stop_report = None;
            r.cont_report = true
        }
        self.ready_add(index);
    }

    pub fn reported(
        &self,
        parent: usize,
        selector: Selector,
        options: u32,
    ) -> Option<(usize, WaitResult)> {
        let mut next = self.get(parent)?.first_ready;
        while let Some(child) = next {
            let child = usize::from(child);
            let r = self.get(child)?;
            next = r.ready_next;
            if !self.takes(child, selector) {
                continue;
            }
            let (pid, uid) = (r.label.pid(), r.credentials.uid);
            if let State::Zombie(end) = r.state
                && options & WEXITED != 0
            {
                return Some((child, WaitResult::Ended { pid, end, uid }));
            }
            if options & WSTOPPED != 0
                && let Some(signal) = r.stop_report
            {
                return Some((child, WaitResult::Stopped { pid, signal, uid }));
            }
            if options & WCONTINUED != 0 && r.cont_report {
                return Some((child, WaitResult::Continued { pid, uid }));
            }
        }
        None
    }

    pub fn consume_report(&mut self, child: usize, result: WaitResult) {
        let r = self.records[child].as_mut().expect("a child");
        match result {
            WaitResult::Stopped { .. } => r.stop_report = None,
            WaitResult::Continued { .. } => r.cont_report = false,
            _ => return,
        }
        if r.stop_report.is_none() && !r.cont_report {
            self.ready_remove(child)
        }
    }

    /// The first zombie child of the record in `parent` that `selector`
    /// takes, and whether it has any child the selector takes.
    /// CHILDREN_MAX steps.
    pub fn zombie(&self, parent: usize, selector: Selector) -> (Option<usize>, bool) {
        let mut any = false;
        for c in self.children(parent) {
            if !self.takes(c, selector) {
                continue;
            }
            any = true;
            if matches!(
                self.records[c].as_ref().map(|r| r.state),
                Some(State::Zombie(_))
            ) {
                return (Some(c), true);
            }
        }
        (None, any)
    }
}

/// The exit place of the record of `label` for the process of `create`,
/// with the service's loop at `loop_level`: the label of the copy of the
/// channel with NOTIFY, the priority of its slot and that of the
/// notification of the end, both the process's ceiling (spec 2, 3.1,
/// decision 1 of 5b), so that the end of a process lifts the service no
/// higher than the process could run, whatever the loop's level.
pub const fn exit_place(label: Label, create: &Create, loop_level: u8) -> ExitPlace {
    let _ = loop_level;
    ExitPlace {
        label: label.exit(),
        slot: create.ceiling,
        notice: create.ceiling,
    }
}

/// What `handle_label` and `process_create` take for an exit place.
/// Whether a caller with the real user ID `uid` and the effective user ID
/// `euid` may set the nice value of a process whose effective user ID is
/// `target` (XSH setpriority, EPERM): root may, and any other caller needs
/// its real or effective user ID to equal the target's effective one.
pub const fn may_renice(uid: u32, euid: u32, target: u32) -> bool {
    euid == 0 || target == euid || target == uid
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExitPlace {
    pub label: u64,
    pub slot: u8,
    pub notice: u8,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every record's `kin` is the count of its live placed children.
    fn counted(t: &Records<u32>) {
        for parent in 0..RECORDS {
            let Some(record) = t.get(parent) else {
                continue;
            };
            let mut count = [0; crate::placing::MAX_CPUS];
            for child in t.children(parent) {
                let child = t.get(child).unwrap();
                if child.placed && !matches!(child.state, State::Zombie(_)) {
                    count[usize::from(child.cpu)] += 1;
                }
            }
            assert_eq!(record.kin, count, "record {parent}");
        }
    }

    fn index(label: Label) -> usize {
        usize::from(label.index)
    }

    /// A child of `parent` with the real and effective user ID `uid`.
    fn child_of_user(t: &mut Records<u32>, parent: Label, uid: u32) -> Label {
        let made = child(t, parent);
        let record = t.get_mut(index(made)).unwrap();
        record.credentials.uid = uid;
        record.credentials.euid = uid;
        made
    }

    /// Children of `under` (and of new parents below it, CHILDREN_MAX each) of user `uid`,
    /// until `count` were made: the labels.
    fn crowd(
        t: &mut Records<u32>,
        under: Label,
        uid: u32,
        count: usize,
    ) -> [Option<Label>; RECORDS] {
        let mut made = [None; RECORDS];
        let mut parent = under;
        for n in 0..count {
            if !t.may_spawn(index(parent)) {
                parent = made[n - 1].unwrap();
            }
            made[n] = Some(child_of_user(t, parent, uid));
        }
        made
    }

    #[test]
    fn one_real_user_holds_user_processes_records_at_most() {
        let mut t = Records::<u32>::new();
        let root = add(&mut t).unwrap();
        t.get_mut(index(root)).unwrap().credentials = Credentials::ROOT;
        let holder = child_of_user(&mut t, root, 1000);
        let made = crowd(&mut t, holder, 1000, USER_PROCESSES - 2);
        let last = made[USER_PROCESSES - 3].unwrap();
        // 159 records of the user: one more may be made.
        assert!(t.user_room(index(last)));
        let one = child_of_user(&mut t, last, 1000);
        assert!(!t.user_room(index(one)));
        assert!(!t.user_room(index(holder)), "every process of the user");
        // Another user and user 0 go on.
        let other = child_of_user(&mut t, root, 1001);
        assert!(t.user_room(index(other)));
        assert!(t.user_room(index(root)));
        // A set-user-ID program counts for its real user, whatever it runs as.
        t.get_mut(index(one)).unwrap().credentials.euid = 0;
        assert!(!t.user_room(index(one)));
        // A zombie keeps its record and its count, until the wait.
        t.exited(index(one), End::Exited(0));
        assert!(!t.user_room(index(holder)));
        t.reap(index(one));
        assert!(t.user_room(index(holder)));
        // A change of the real user ID moves a record with no check.
        let moved = child_of_user(&mut t, root, 1001);
        t.get_mut(index(moved)).unwrap().credentials.uid = 1000;
        assert!(!t.user_room(index(holder)));
        t.get_mut(index(moved)).unwrap().credentials.uid = 1001;
        assert!(t.user_room(index(holder)));
    }

    #[test]
    fn the_last_records_are_for_user_0() {
        let mut t = Records::<u32>::new();
        let root = add(&mut t).unwrap();
        t.get_mut(index(root)).unwrap().credentials = Credentials::ROOT;
        let first = child_of_user(&mut t, root, 1000);
        crowd(&mut t, first, 1000, 149);
        let second = child_of_user(&mut t, root, 1001);
        // Root, 150 records of user 1000 and the second user's: 152. The second user takes
        // records until RECORD_RESERVE stay free, far below its own limit.
        let mut parent = second;
        let mut taken = 1;
        while t.user_room(index(parent)) {
            if !t.may_spawn(index(parent)) {
                parent = child_of_user(&mut t, root, 1001);
            } else {
                child_of_user(&mut t, parent, 1001);
            }
            taken += 1;
            assert!(taken <= RECORDS);
        }
        assert_eq!(t.count(), RECORDS - RECORD_RESERVE);
        assert!(!t.user_room(index(first)));
        assert!(t.user_room(index(root)), "user 0 takes the rest");
    }

    #[test]
    fn kin_follows_a_child_through_exec_end_and_reuse_of_its_record() {
        let mut t = Records::<u32>::new();
        let root = add(&mut t).unwrap();
        let (a, b) = (child(&mut t, root), child(&mut t, root));
        t.set_cpu(index(a), 1);
        t.set_cpu(index(b), 1);
        counted(&t);
        // The sibling on CPU 1, without the image itself.
        assert_eq!(t.kin(index(a))[1], 1);
        // Exec places the same record again.
        t.set_cpu(index(a), 2);
        counted(&t);
        assert_eq!((t.kin(index(a))[1], t.kin(index(b))[2]), (1, 1));
        // A zombie counts no more, before the parent waits for it.
        t.exited(index(a), End::Exited(0));
        counted(&t);
        assert_eq!(t.get(index(root)).unwrap().kin[2], 0);
        t.reap(index(a));
        let again = child(&mut t, root);
        assert_eq!(index(again), index(a));
        assert_eq!(t.get(index(again)).unwrap().kin, [0; MAX_CPUS]);
        t.set_cpu(index(again), 3);
        counted(&t);
    }

    #[test]
    fn the_children_of_a_parent_that_ended_have_no_kin() {
        let mut t = Records::<u32>::new();
        let root = add(&mut t).unwrap();
        let middle = child(&mut t, root);
        let (a, b) = (child(&mut t, middle), child(&mut t, middle));
        t.set_cpu(index(middle), 1);
        t.set_cpu(index(a), 2);
        t.set_cpu(index(b), 3);
        t.exited(index(middle), End::Exited(0));
        counted(&t);
        // Orphans are the service's: none counts for the grandparent, none
        // sees the other.
        assert_eq!(t.get(index(root)).unwrap().kin, [0; MAX_CPUS]);
        assert_eq!(t.kin(index(a)), [0; MAX_CPUS]);
        t.exited(index(a), End::Exited(0));
        counted(&t);
    }

    #[test]
    fn a_double_fork_leaves_the_grandchild_outside_the_counts() {
        let mut t = Records::<u32>::new();
        let server = add(&mut t).unwrap();
        let middle = child(&mut t, server);
        t.set_cpu(index(middle), 1);
        let daemon = child(&mut t, middle);
        t.set_cpu(index(daemon), 2);
        // While the middle process lives, the grandchild is its child only.
        assert_eq!(t.get(index(server)).unwrap().kin[1..3], [1, 0]);
        counted(&t);
        t.exited(index(middle), End::Exited(0));
        t.set_cpu(index(daemon), 3);
        counted(&t);
        assert_eq!(t.get(index(server)).unwrap().kin, [0; MAX_CPUS]);
        assert_eq!(t.kin(index(daemon)), [0; MAX_CPUS]);
    }

    #[test]
    fn the_placed_cpu_is_the_one_asked_for_and_none_before_a_placement() {
        let mut t = Records::<u32>::new();
        let make = |t: &mut Records<u32>| {
            let label = t.next_label().unwrap();
            t.insert(label, 0, None, Credentials::ROOT, 31, Join::NewSession)
        };
        let (parent, child) = (make(&mut t), make(&mut t));
        // Never placed (an adopted record): CPU 0 is no placement.
        assert_eq!(t.placed_cpu(parent), None);
        for (index, cpu) in [(parent, 1), (child, 3)] {
            let record = t.get_mut(index).unwrap();
            (record.cpu, record.placed) = (cpu, true);
        }
        // The two records differ, so asking for the child's CPU where the
        // parent's is meant shows.
        assert_eq!(t.placed_cpu(parent), Some(1));
        assert_eq!(t.placed_cpu(child), Some(3));
        assert_eq!(t.placed_cpu(99), None);
    }

    /// The four calls that change what a service remembers of a process (setuid and setgid,
    /// setgroups, and setrlimit of the file size) report a change at once, and the program raises
    /// the generation of the record on each report before it answers (`generations.raise` after
    /// `change_credentials`, and after `set_groups` and `set_limit` when they say `true`, in
    /// main.rs): a service that stores a Vouch (datafs for its file size limit and its groups) asks
    /// again at the next request. A call that changes nothing reports no change.
    #[test]
    fn the_calls_that_change_an_identity_report_the_change_that_moves_the_generation() {
        let mut t = Records::<u32>::new();
        let label = t.next_label().unwrap();
        let index = t.insert(label, 0, None, Credentials::ROOT, 31, Join::NewSession);
        let generation = 1;
        assert_eq!(
            t.change_credentials(index, proto_process::Change::Gid, 1000, generation),
            Ok(())
        );
        assert_eq!(t.get(index).unwrap().credentials.gid, 1000);
        let mut groups = proto_process::Groups::EMPTY;
        groups.count = 2;
        groups.ids[..2].copy_from_slice(&[10, 20]);
        assert_eq!(t.set_groups(index, groups, generation), Ok(true));
        assert_eq!(t.set_groups(index, groups, generation), Ok(false));
        let limit = proto_process::Limit {
            soft: 4096,
            hard: 4096,
        };
        assert_eq!(
            t.set_limit(index, proto_process::FSIZE, limit, generation),
            Ok(true)
        );
        assert_eq!(
            t.set_limit(index, proto_process::FSIZE, limit, generation),
            Ok(false)
        );
        let record = t.get(index).unwrap();
        assert_eq!(record.groups, groups);
        assert_eq!(record.limits.values[proto_process::FSIZE], limit);
        assert_eq!(
            t.change_credentials(index, proto_process::Change::Uid, 7, generation),
            Ok(())
        );
        assert_eq!(t.get(index).unwrap().credentials.uid, 7);
    }

    #[test]
    fn renice_follows_the_effective_id_of_the_target() {
        // A caller of the user 7 may set the nice of a process whose
        // effective user is 7, whatever its real user is, and no other.
        assert!(may_renice(7, 7, 7));
        assert!(may_renice(7, 9, 7));
        assert!(may_renice(7, 9, 9));
        assert!(!may_renice(7, 7, 0));
        assert!(!may_renice(7, 7, 8));
        assert!(may_renice(7, 0, 8));
    }

    #[test]
    fn the_counter_of_places_follows_the_marks_and_equals_the_walk() {
        let mut t = Records::<u32>::new();
        let make = |t: &mut Records<u32>| {
            let label = t.next_label().unwrap();
            t.insert(label, 0, None, Credentials::ROOT, 31, Join::NewSession)
        };
        let (a, b, c) = (make(&mut t), make(&mut t), make(&mut t));
        for r in [a, b, c] {
            t.get_mut(r).unwrap().state = State::Alive;
        }
        let hold = |grant, holds| {
            Some(Mark {
                grant,
                depth: 1,
                holds,
            })
        };
        let same = |t: &Records<u32>| {
            for g in 0..4 {
                assert_eq!(t.places_held(g), t.places_held_by_walk(g), "grant {g}");
            }
        };
        same(&t);
        assert_eq!((t.places_held(0), t.places_held(1)), (0, 0));
        t.set_mark(a, hold(0, true));
        t.set_mark(b, hold(0, true));
        t.set_mark(c, hold(1, true));
        assert_eq!((t.places_held(0), t.places_held(1)), (2, 1));
        same(&t);
        // A marked record that holds no place counts for none.
        t.set_mark(c, hold(1, false));
        assert_eq!(t.places_held(1), 0);
        // A new mark of a holder (an exec) takes its place off.
        t.set_mark(a, None);
        assert_eq!(t.places_held(0), 1);
        same(&t);
        // The end of a holder gives its place back, once.
        let (_, _) = t.exited(b, End::exited(0));
        assert_eq!(t.places_held(0), 0);
        same(&t);
    }

    #[test]
    fn exhausted_credentials_leave_the_real_record_unchanged() {
        let mut t = Records::<u32>::new();
        let label = t.next_label().unwrap();
        let index = t.insert(label, 0, None, Credentials::ROOT, 31, Join::NewSession);
        let last = proto_process::GENERATION_DEAD - 1;
        assert_eq!(
            t.change_credentials(index, proto_process::Change::EffectiveUid, 33, last),
            Err(proto_process::AGAIN)
        );
        assert_eq!(t.get(index).unwrap().credentials, Credentials::ROOT);
        t.change_credentials(index, proto_process::Change::EffectiveUid, 33, last - 1)
            .unwrap();
        assert_eq!(t.get(index).unwrap().credentials.euid, 33);
        let retained = t.get(index).unwrap().credentials;
        assert_eq!(
            t.change_credentials(index, proto_process::Change::EffectiveUid, 0, u64::MAX),
            Err(proto_process::NO_PROCESS)
        );
        assert_eq!(t.get(index).unwrap().credentials, retained);
        assert_eq!(t.exited(index, End::exited(0)).0, Exit::Reaped);
    }

    #[test]
    fn retiring_a_free_credentials_index_keeps_other_indices_available() {
        let mut t = Records::<u32>::new();
        let retired = t.next_label().unwrap();
        t.retire_next(retired);
        assert_eq!(t.count(), 1);
        assert!(!t.listed[usize::from(retired.index)]);
        let live = t.next_label().unwrap();
        assert_eq!(live.index, 1);
        let index = t.insert(live, 0, None, Credentials::ROOT, 31, Join::NewSession);
        t.exited(index, End::exited(0));
        assert_eq!(t.next_label().unwrap().index, live.index);
        assert_eq!(t.count(), 1);
        t.settle(usize::from(retired.index));
        assert!(!t.listed[usize::from(retired.index)]);
    }

    #[test]
    fn an_exhausted_record_index_never_reissues_its_identity() {
        let mut t = Records::<u32>::new();
        t.generations[0] = proto_process::GENERATION_MAX - 1;
        let last = t.next_label().unwrap();
        assert_eq!(last.index, 0);
        assert_eq!(last.generation, proto_process::GENERATION_MAX);
        let index = t.insert(last, 0, None, Credentials::ROOT, 31, Join::NewSession);
        assert_eq!(t.find_identity(last.identity()), Some(index));
        assert_eq!(t.exited(index, End::exited(0)).0, Exit::Reaped);
        assert_eq!(t.find_identity(last.identity()), None);
        assert!(!t.listed[index]);
        assert_eq!(t.count(), 1, "the exhausted index remains unavailable");
        let next = t.next_label().unwrap();
        assert_eq!(next.index, 1);
        assert_eq!(next.generation, 1);
        t.insert(next, 0, None, Credentials::ROOT, 31, Join::NewSession);
        assert_eq!(t.find_identity(last.identity()), None);
        assert_eq!(t.find_loader(last.loader()), None);
        assert_eq!(t.find_identity(next.identity()), Some(1));
    }
    use proto_process::{SIGKILL, SIGSEGV};

    fn add(t: &mut Records<u32>) -> Option<Label> {
        let label = t.next_label()?;
        t.insert(label, 0, None, Credentials::NOBODY, 31, Join::Inherit);
        Some(label)
    }

    /// A child of `parent`, LOADING.
    fn loading(t: &mut Records<u32>, parent: Label) -> Label {
        let label = t.next_label().unwrap();
        let parent = Some(usize::from(parent.index));
        t.insert(label, 0, parent, Credentials::ROOT, 31, Join::Inherit);
        label
    }

    /// A child of `parent` that was loaded.
    fn child(t: &mut Records<u32>, parent: Label) -> Label {
        let label = loading(t, parent);
        t.get_mut(usize::from(label.index)).unwrap().state = State::Alive;
        label
    }

    /// The end of the process of `label`, through its exit place.
    fn end(t: &mut Records<u32>, label: Label, end: End) -> (Exit, Orphans) {
        let index = t.find_exit(label.exit()).expect("a live record");
        t.exited(index, end)
    }

    fn state(t: &Records<u32>, label: Label) -> Option<State> {
        t.find(label.raw()).map(|i| t.get(i).unwrap().state)
    }

    #[test]
    fn a_zombie_answers_to_no_request_of_its_session() {
        let mut t = Records::<u32>::new();
        let parent = add(&mut t).unwrap();
        let gone = child(&mut t, parent);
        let index = usize::from(gone.index);
        assert_eq!(t.find_running(gone.raw()), Some(index));
        assert!(matches!(
            end(&mut t, gone, End::Exited(0)).0,
            Exit::Zombie { .. }
        ));
        assert_eq!(t.find(gone.raw()), Some(index));
        assert_eq!(t.find_running(gone.raw()), None);
    }

    #[test]
    fn new_status_replaces_wnowait_stop_continue_and_exit() {
        let mut t = Records::<u32>::new();
        let parent_label = add(&mut t).unwrap();
        let child_label = child(&mut t, parent_label);
        let (parent, child) = (
            usize::from(parent_label.index),
            usize::from(child_label.index),
        );
        let selector = Selector::Any;
        t.report(child, Some(proto_process::SIGSTOP));
        assert!(matches!(
            t.reported(parent, selector, WSTOPPED),
            Some((_, WaitResult::Stopped { .. }))
        ));
        t.report(child, None);
        assert_eq!(t.reported(parent, selector, WSTOPPED), None);
        assert!(matches!(
            t.reported(parent, selector, WCONTINUED),
            Some((_, WaitResult::Continued { .. }))
        ));
        t.report(child, Some(proto_process::SIGTSTP));
        assert_eq!(t.reported(parent, selector, WCONTINUED), None);
        t.exited(child, End::Exited(7));
        assert_eq!(t.reported(parent, selector, WSTOPPED | WCONTINUED), None);
        assert!(matches!(
            t.reported(parent, selector, WEXITED),
            Some((_, WaitResult::Ended { .. }))
        ));
    }

    #[test]
    fn the_bound_is_records_and_an_ended_record_frees_its_index() {
        let mut t = Records::<u32>::new();
        let labels: Vec<Label> = (0..RECORDS).map(|_| add(&mut t).unwrap()).collect();
        assert_eq!(t.count(), RECORDS);
        assert_eq!(t.next_label(), None, "FULL with every record taken");
        let gone = labels[17];
        assert_eq!(end(&mut t, gone, End::Exited(0)).0, Exit::Reaped);
        assert_eq!(t.find_exit(gone.exit()), None, "a record goes once");
        assert_eq!(t.count(), RECORDS - 1);
        let next = add(&mut t).unwrap();
        assert_eq!(next.index, gone.index, "the index freed last comes first");
        assert_eq!(next.pid(), gone.pid() + RECORDS as u32, "one generation on");
        for label in labels.iter().filter(|l| **l != gone) {
            end(&mut t, *label, End::Exited(0));
        }
        end(&mut t, next, End::Exited(0));
        assert_eq!(t.count(), 0);
    }

    /// Only the exit label of a live record names it for its end: its
    /// session's label, the identity label, both place bits, a label of
    /// the gone generation and an index with no record name nothing.
    #[test]
    fn the_exit_label_alone_ends_a_record() {
        let mut t = Records::<u32>::new();
        let live = add(&mut t).unwrap();
        let stale = Label {
            generation: live.generation + 1,
            ..live
        };
        let free = Label {
            index: live.index + 1,
            ..live
        };
        for raw in [
            live.raw(),
            live.identity(),
            live.exit() | live.identity(),
            stale.exit(),
            free.exit(),
            0,
        ] {
            assert_eq!(t.find_exit(raw), None, "{raw:#x}");
        }
        assert_eq!(t.find(live.raw()), Some(usize::from(live.index)));
        assert_eq!(
            t.find(live.exit()),
            None,
            "no request through the exit place"
        );
        assert_eq!(end(&mut t, live, End::Exited(3)).0, Exit::Reaped);
        // A notification of the old generation after the index came back
        // names nothing.
        let next = add(&mut t).unwrap();
        assert_eq!(next.index, live.index);
        assert_eq!(t.find_exit(live.exit()), None);
        assert_eq!(t.find(next.raw()), Some(usize::from(next.index)));
    }

    /// The identity label names the record in the table, and only through
    /// its place: the work label does not name it, nor the old generation.
    #[test]
    fn the_identity_label_names_its_record_through_its_place() {
        let mut t = Records::<u32>::new();
        let live = add(&mut t).unwrap();
        let stale = Label {
            generation: live.generation + 1,
            ..live
        };
        assert_eq!(t.find_identity(live.identity()), Some(at(live)));
        assert_eq!(t.find(live.identity()), None, "no work through it");
        assert_eq!(t.find_identity(live.raw()), None);
        assert_eq!(t.find_identity(live.exit()), None);
        assert_eq!(t.find_identity(stale.identity()), None);
        end(&mut t, live, End::Exited(0));
        assert_eq!(
            t.find_identity(live.identity()),
            None,
            "gone with the record"
        );
    }

    #[test]
    fn labels_the_service_did_not_give_name_no_record() {
        let mut t = Records::<u32>::new();
        let live = add(&mut t).unwrap();
        let stale = Label {
            generation: live.generation + 1,
            ..live
        };
        assert_eq!(state(&t, live), Some(State::Loading));
        for raw in [0, 0x1234, stale.raw(), live.raw() | 1 << 62 | 1 << 61] {
            assert_eq!(t.find(raw), None, "{raw:#x}");
        }
        assert_eq!(t.find_pid(live.pid()), Some(usize::from(live.index)));
        assert_eq!(t.find_pid(stale.pid()), None);
        assert_eq!(t.find_pid(1), None);
    }

    /// A user other than 0 gets the level of the ordinary programs, one whose
    /// real, effective or saved ID is 0 the limit of its line of descent.
    #[test]
    fn the_ceiling_follows_the_user_and_the_limit() {
        let user = Credentials {
            uid: 1000,
            euid: 1000,
            suid: 1000,
            gid: 0,
            egid: 0,
            sgid: 0,
        };
        assert_eq!(ceiling_for(user, 31, 0), 2);
        assert_eq!(ceiling_for(user, 1, 0), 1);
        assert_eq!(ceiling_for(user, 33, 33), 33, "the grant of init's table");
        assert_eq!(ceiling_for(Credentials::ROOT, 31, 0), 31);
        assert_eq!(ceiling_for(Credentials::ROOT, 40, 0), 40);
        for ids in [(0, 1000, 1000), (1000, 0, 1000), (1000, 1000, 0)] {
            let c = Credentials {
                uid: ids.0,
                euid: ids.1,
                suid: ids.2,
                ..user
            };
            assert_eq!(ceiling_for(c, 31, 0), 31, "{ids:?}");
        }
    }

    /// The end of a process is heard at its ceiling, below the loop's
    /// level (40, the service of the tables) or above it.
    #[test]
    fn the_exit_place_is_at_the_ceiling_of_the_process() {
        let label = Label {
            index: 3,
            generation: 1,
        };
        for (ceiling, loop_level) in [(31, 40), (1, 40), (40, 40), (31, 52)] {
            let create = Create {
                quota: 64 * 4096,
                handle_limit: 16,
                ceiling,
                priority: ceiling,
                root: false,
                cpus: 0,
                ticket: 0,
                name: [0; proto_process::NAME_LEN],
                free: 0,
            };
            let place = exit_place(label, &create, loop_level);
            assert_eq!(place.label, label.exit());
            assert_eq!(
                (place.slot, place.notice),
                (ceiling, ceiling),
                "{ceiling} {loop_level}"
            );
        }
    }

    /// A record has CHILDREN_MAX children at most, its zombies among
    /// them; a child taken by a wait frees its place, and one in the middle
    /// of the list leaves the others linked.
    #[test]
    fn a_record_has_children_max_children() {
        let mut t = Records::<u32>::new();
        let parent = add(&mut t).unwrap();
        let p = usize::from(parent.index);
        let children: Vec<Label> = (0..CHILDREN_MAX)
            .map(|_| {
                assert!(t.may_spawn(p));
                child(&mut t, parent)
            })
            .collect();
        assert!(!t.may_spawn(p), "the 33rd child is refused");
        assert_eq!(t.children(p).count(), CHILDREN_MAX as usize);
        for c in &children {
            let record = t.get(usize::from(c.index)).unwrap();
            assert_eq!(record.parent, parent.pid());
            assert_eq!(record.parent_index, Some(parent.index));
            assert_eq!((record.pgid, record.sid), (parent.pid(), parent.pid()));
        }
        let (exit, _) = end(&mut t, children[5], End::Exited(7));
        assert_eq!(exit, Exit::Zombie { parent: p });
        assert!(!t.may_spawn(p), "a zombie counts");
        assert!(t.reap(usize::from(children[5].index)).is_some());
        assert!(t.may_spawn(p), "a child that was taken frees its place");
        assert_eq!(t.children(p).count(), CHILDREN_MAX as usize - 1);
        for c in [children[31], children[0]] {
            end(&mut t, c, End::Exited(0));
            assert!(t.reap(usize::from(c.index)).is_some());
        }
        assert_eq!(t.children(p).count(), CHILDREN_MAX as usize - 3);
        assert_eq!(t.get(p).unwrap().children, CHILDREN_MAX - 3);
        assert!(
            t.reap(usize::from(children[1].index)).is_none(),
            "a live child stays"
        );
    }

    /// The zombie a wait takes: by PID, any, by group; a child of another
    /// record is none of the parent's, a LOADING child is none, and one
    /// that ended LOADING leaves no zombie.
    #[test]
    fn a_wait_finds_the_zombies_of_its_selector() {
        let mut t = Records::<u32>::new();
        let parent = add(&mut t).unwrap();
        let other = add(&mut t).unwrap();
        let p = usize::from(parent.index);
        let failed = loading(&mut t, parent);
        assert_eq!(
            t.zombie(p, Selector::Any),
            (None, false),
            "a LOADING child is none"
        );
        assert_eq!(end(&mut t, failed, End::Signaled(SIGKILL)).0, Exit::Reaped);
        assert_eq!(t.get(p).unwrap().children, 0);
        let a = child(&mut t, parent);
        let b = child(&mut t, parent);
        let foreign = child(&mut t, other);
        assert_eq!(t.zombie(p, Selector::Any), (None, true));
        assert_eq!(t.zombie(p, Selector::Pid(foreign.pid())), (None, false));
        end(&mut t, foreign, End::Exited(1));
        assert_eq!(
            t.zombie(p, Selector::Any),
            (None, true),
            "a foreign zombie is none"
        );
        end(&mut t, b, End::Signaled(SIGSEGV));
        let b_index = usize::from(b.index);
        assert_eq!(t.zombie(p, Selector::Any), (Some(b_index), true));
        assert_eq!(t.zombie(p, Selector::Pid(a.pid())), (None, true));
        assert_eq!(
            t.zombie(p, Selector::Group(parent.pid())),
            (Some(b_index), true)
        );
        assert_eq!(t.zombie(p, Selector::Group(999)), (None, false));
        assert_eq!(state(&t, b), Some(State::Zombie(End::Signaled(SIGSEGV))));
        assert!(t.reap(b_index).is_some());
        assert_eq!(
            t.zombie(p, Selector::Pid(b.pid())),
            (None, false),
            "taken: ECHILD"
        );
    }

    /// The children of a record whose process ended get PID 1: the live
    /// ones are orphans, the zombies go at once, and their later end
    /// leaves no zombie; a new record in the old index is no parent.
    #[test]
    fn the_children_of_an_ended_record_get_pid_1() {
        let mut t = Records::<u32>::new();
        let grand = add(&mut t).unwrap();
        let parent = child(&mut t, grand);
        let a = child(&mut t, parent);
        let b = child(&mut t, parent);
        end(&mut t, b, End::Exited(0));
        let (exit, orphans) = end(&mut t, parent, End::Exited(0));
        assert_eq!(
            exit,
            Exit::Zombie {
                parent: usize::from(grand.index)
            }
        );
        assert_eq!(orphans.as_slice(), [a.index]);
        assert_eq!(state(&t, b), None, "the zombie went with its parent's end");
        let record = t.get(usize::from(a.index)).unwrap();
        assert_eq!((record.parent, record.parent_index), (INIT_PID, None));
        assert_eq!(end(&mut t, a, End::Exited(0)).0, Exit::Reaped);
        assert!(t.reap(usize::from(parent.index)).is_some());
        let next = add(&mut t).unwrap();
        assert_eq!(t.children(usize::from(next.index)).count(), 0);
        assert_eq!(t.get(usize::from(grand.index)).unwrap().children, 0);
    }

    /// A child of `parent` in `join`, alive.
    fn child_in(t: &mut Records<u32>, parent: Label, join: Join) -> Label {
        let label = t.next_label().unwrap();
        let p = Some(usize::from(parent.index));
        t.insert(label, 0, p, Credentials::ROOT, 31, join);
        t.get_mut(usize::from(label.index)).unwrap().state = State::Alive;
        label
    }

    fn at(l: Label) -> usize {
        usize::from(l.index)
    }

    /// A table record leads a group and a session of its own PID; a child
    /// is in its parent's, or in a group or a session of its own PID.
    #[test]
    fn a_record_starts_in_a_group_and_a_session() {
        let mut t = Records::<u32>::new();
        let p = add(&mut t).unwrap();
        let a = child_in(&mut t, p, Join::Inherit);
        let b = child_in(&mut t, p, Join::NewGroup);
        let c = child_in(&mut t, p, Join::NewSession);
        let ids = |l: Label| {
            let r = t.get(at(l)).unwrap();
            (r.pgid, r.sid)
        };
        assert_eq!(ids(p), (p.pid(), p.pid()));
        assert_eq!(ids(a), (p.pid(), p.pid()));
        assert_eq!(ids(b), (b.pid(), p.pid()));
        assert_eq!(ids(c), (c.pid(), c.pid()));
        assert_eq!(t.members(p.pid()), 2);
        assert_eq!(t.members(b.pid()), 1);
        assert_eq!(t.session_of(b.pid()), Some(p.pid()));
        assert_eq!(t.session_of(c.pid()), Some(c.pid()));
        assert_eq!(t.members(999), 0);
        assert_eq!(t.orphaned(999), None);
    }

    /// XBD 3.247: a group is an orphan when no member has a parent in
    /// another group of its session. A table record's group is one (its
    /// parent is the service); a child group of a record of the same
    /// session is not, until its parent goes or leaves the session.
    #[test]
    fn a_group_is_an_orphan_when_no_parent_is_a_link() {
        let mut t = Records::<u32>::new();
        let p = add(&mut t).unwrap();
        let a = child_in(&mut t, p, Join::NewGroup);
        let session_child = child_in(&mut t, p, Join::NewSession);
        let grandchild = child_in(&mut t, a, Join::Inherit);
        assert_eq!(t.orphaned(p.pid()), Some(true), "its parent is the service");
        assert_eq!(
            t.orphaned(a.pid()),
            Some(false),
            "a's parent p is in another group"
        );
        assert_eq!(
            t.orphaned(session_child.pid()),
            Some(true),
            "p is in another session: no link"
        );
        // The parent goes: its child's link goes with it.
        end(&mut t, p, End::Exited(0));
        assert_eq!(t.orphaned(a.pid()), Some(true));
        assert_eq!(t.members(a.pid()), 2, "a and its child stay members");
        // The grandchild's parent is in its own group: no link either way.
        assert_eq!(t.orphaned(grandchild.pid()), None);
    }

    /// setpgid moves a record and recounts the links of its children: a
    /// child that shared its parent's group is linked once the parent
    /// leaves, and the old group, which had no link, is not an orphan.
    #[test]
    fn moving_a_parent_recounts_the_links_of_its_children() {
        let mut t = Records::<u32>::new();
        let p = add(&mut t).unwrap();
        let mid = child_in(&mut t, p, Join::Inherit);
        let kid = child_in(&mut t, mid, Join::Inherit);
        assert_eq!(t.orphaned(p.pid()), Some(true));
        assert_eq!(t.set_pgid(at(mid), 0, 0), Ok(()));
        assert_eq!(t.get(at(mid)).unwrap().pgid, mid.pid());
        assert_eq!(
            t.orphaned(mid.pid()),
            Some(false),
            "mid's parent p is a link"
        );
        assert_eq!(
            t.orphaned(p.pid()),
            Some(false),
            "kid's parent mid left the group"
        );
        assert_eq!((t.members(p.pid()), t.members(mid.pid())), (2, 1));
        // The child follows its parent into the group, no link left.
        assert_eq!(t.set_pgid(at(kid), 0, mid.pid()), Ok(()));
        assert_eq!(t.orphaned(p.pid()), Some(true));
        assert_eq!(t.orphaned(mid.pid()), Some(false));
        assert_eq!(t.members(mid.pid()), 2);
        // A zombie member links nothing: mid ends, kid goes to the service.
        end(&mut t, mid, End::Exited(0));
        assert_eq!(t.orphaned(mid.pid()), Some(true));
    }

    /// The PID of a group's leader is not given again while a member
    /// lives, and the place stays held after the leader is gone.
    #[test]
    fn the_pid_of_a_leader_is_held_while_a_member_lives() {
        let mut t = Records::<u32>::new();
        let p = add(&mut t).unwrap();
        let leader = child_in(&mut t, p, Join::NewGroup);
        let member = child_in(&mut t, leader, Join::Inherit);
        assert_eq!(member_group(&t, member), leader.pid());
        end(&mut t, leader, End::Exited(0));
        assert!(t.reap(at(leader)).is_some());
        assert_eq!(t.find_pid(leader.pid()), None, "the record is gone");
        assert!(t.held(leader.pid()), "the group still carries the number");
        assert_eq!(t.members(leader.pid()), 1);
        // Every index but the held ones can be taken: the held place is
        // never the next, and PIDs of its index never come back.
        let mut taken = Vec::new();
        while let Some(label) = t.next_label() {
            assert_ne!(label.index, leader.index, "a held place is not given");
            taken.push(add(&mut t).unwrap());
        }
        assert_eq!(
            taken.len(),
            RECORDS - 3,
            "p, the held place and its member are taken"
        );
        for l in taken {
            end(&mut t, l, End::Exited(0));
        }
        // The last member goes: the place is free, one generation on.
        end(&mut t, member, End::Exited(0));
        assert!(!t.held(leader.pid()));
        // Its index is among the free ones now, one generation on.
        let again = (0..RECORDS).find_map(|_| {
            let label = add(&mut t)?;
            (label.index == leader.index).then_some(label)
        });
        assert_eq!(again.map(|l| l.generation), Some(leader.generation + 1));
    }

    fn member_group(t: &Records<u32>, l: Label) -> u32 {
        t.get(at(l)).unwrap().pgid
    }

    /// A session's number is held by its members too: the leader's place
    /// is not free while a record is in the session.
    #[test]
    fn the_pid_of_a_session_leader_is_held_while_its_session_lives() {
        let mut t = Records::<u32>::new();
        let p = add(&mut t).unwrap();
        let leader = child_in(&mut t, p, Join::NewSession);
        let member = child_in(&mut t, leader, Join::Inherit);
        end(&mut t, leader, End::Exited(0));
        t.reap(at(leader));
        assert!(t.held(leader.pid()));
        // The member is also in the group that has the leader's number.
        assert_eq!(t.members(leader.pid()), 1);
        assert_eq!(t.set_sid(at(member)), Ok(member.pid()));
        assert!(
            !t.held(leader.pid()),
            "no member of group or session is left"
        );
        assert!(t.held(member.pid()));
    }

    /// setpgid by the numbers of [P24-SETPGID].
    #[test]
    fn setpgid_refuses_by_the_posix_rules() {
        let mut t = Records::<u32>::new();
        let p = add(&mut t).unwrap();
        let other = add(&mut t).unwrap();
        let a = child_in(&mut t, p, Join::Inherit);
        let b = child_in(&mut t, p, Join::NewSession);
        let loading = loading(&mut t, p);
        let g = child_in(&mut t, a, Join::Inherit);
        assert_eq!(
            t.set_pgid(at(p), 0, 0),
            Err(GroupError::Permission),
            "a session leader"
        );
        // A child of fork moves until it execs; one that ran a program of
        // its own (posix_spawn or exec) does not.
        let f = child_in(&mut t, p, Join::Inherit);
        assert_eq!(t.set_pgid(at(p), f.pid(), 0), Ok(()), "a child of fork");
        assert_eq!(t.pgid_of(at(p), f.pid()), Some(f.pid()));
        assert_eq!(
            t.set_pgid(at(p), f.pid(), p.pid()),
            Ok(()),
            "back to the parent's"
        );
        assert_eq!(t.pgid_of(at(p), f.pid()), Some(p.pid()));
        t.get_mut(at(a)).unwrap().execed = true;
        assert_eq!(
            t.set_pgid(at(p), a.pid(), a.pid()),
            Err(GroupError::Access),
            "a child ran a program of its own"
        );
        assert_eq!(
            t.set_pgid(at(p), b.pid(), 0),
            Err(GroupError::Permission),
            "a child of another session"
        );
        assert_eq!(
            t.set_pgid(at(p), g.pid(), 0),
            Err(GroupError::NoProcess),
            "a grandchild"
        );
        assert_eq!(
            t.set_pgid(at(p), other.pid(), 0),
            Err(GroupError::NoProcess),
            "no child"
        );
        assert_eq!(
            t.set_pgid(at(p), loading.pid(), 0),
            Err(GroupError::NoProcess),
            "not started"
        );
        assert_eq!(t.set_pgid(at(p), 999_999, 0), Err(GroupError::NoProcess));
        assert_eq!(
            t.set_pgid(at(a), 0, other.pid()),
            Err(GroupError::Permission),
            "a group of another session"
        );
        assert_eq!(
            t.set_pgid(at(a), 0, 12_345),
            Err(GroupError::Permission),
            "no such group"
        );
        assert_eq!(
            t.set_pgid(at(a), a.pid(), a.pid()),
            Ok(()),
            "itself, by PID"
        );
        assert_eq!(member_group(&t, a), a.pid());
        // g joins a's group by a new group of the same session: its parent's.
        assert_eq!(t.set_pgid(at(g), 0, a.pid()), Ok(()));
        assert_eq!(
            t.set_pgid(at(g), 0, p.pid()),
            Ok(()),
            "back to the first group"
        );
        assert_eq!(t.set_pgid(at(g), 0, 0), Ok(()));
        assert_eq!(member_group(&t, g), g.pid());
        assert_eq!(t.members(a.pid()), 1);
    }

    /// setsid: a new session and group of the caller's PID, EPERM for a
    /// leader of a group; getpgid and getsid see every record, a zombie too.
    #[test]
    fn setsid_and_the_getters() {
        let mut t = Records::<u32>::new();
        let p = add(&mut t).unwrap();
        let a = child_in(&mut t, p, Join::Inherit);
        let b = child_in(&mut t, p, Join::NewGroup);
        assert_eq!(
            t.set_sid(at(p)),
            Err(GroupError::Permission),
            "p leads a group"
        );
        assert_eq!(
            t.set_sid(at(b)),
            Err(GroupError::Permission),
            "b leads a group"
        );
        assert_eq!(t.set_sid(at(a)), Ok(a.pid()));
        assert_eq!(t.sid_of(at(a), 0), Some(a.pid()));
        assert_eq!(t.pgid_of(at(a), 0), Some(a.pid()));
        assert_eq!(t.sid_of(at(p), a.pid()), Some(a.pid()));
        assert_eq!(t.pgid_of(at(p), b.pid()), Some(b.pid()));
        assert_eq!(t.sid_of(at(p), 0), Some(p.pid()));
        assert_eq!(t.members(p.pid()), 1, "a left p's group");
        assert_eq!(t.set_sid(at(a)), Err(GroupError::Permission), "a leads now");
        end(&mut t, b, End::Exited(0));
        assert_eq!(
            t.pgid_of(at(p), b.pid()),
            Some(b.pid()),
            "a zombie keeps its group"
        );
        assert_eq!(t.pgid_of(at(p), 999_999), None);
        let loading = loading(&mut t, p);
        assert_eq!(
            t.pgid_of(at(p), loading.pid()),
            None,
            "a LOADING record is none"
        );
    }

    /// setsid of a former group leader: its group lives on with a member,
    /// so the number is taken (EPERM), whatever group the caller is in now.
    #[test]
    fn setsid_of_a_leader_whose_group_lives_on() {
        let mut t = Records::<u32>::new();
        let p = add(&mut t).unwrap();
        let b = child_in(&mut t, p, Join::NewGroup);
        let _member = child_in(&mut t, p, Join::Group(b.pid()));
        assert_eq!(t.set_pgid(at(b), 0, p.pid()), Ok(()), "b leaves its group");
        assert_eq!(t.members(b.pid()), 1);
        assert_eq!(t.set_sid(at(b)), Err(GroupError::Permission));
    }

    /// Spawn's group flags: a group of its own, an existing group of the
    /// parent's session, its own session; both flags and a group of
    /// another session or none are refused.
    #[test]
    fn spawn_flags_choose_the_group_and_session() {
        let mut t = Records::<u32>::new();
        let p = add(&mut t).unwrap();
        let other = add(&mut t).unwrap();
        let a = child_in(&mut t, p, Join::NewGroup);
        let (pi, own) = (at(p), 777);
        let (group, sess) = (SPAWN_SETPGROUP, SPAWN_SETSID);
        assert_eq!(t.joining(pi, 0, 5, own), Some(Join::Inherit));
        assert_eq!(t.joining(pi, group, 0, own), Some(Join::NewGroup));
        assert_eq!(t.joining(pi, group, own, own), Some(Join::NewGroup));
        assert_eq!(
            t.joining(pi, group, a.pid(), own),
            Some(Join::Group(a.pid()))
        );
        assert_eq!(
            t.joining(pi, group, other.pid(), own),
            None,
            "another session"
        );
        assert_eq!(t.joining(pi, group, 4242, own), None, "no such group");
        assert_eq!(t.joining(pi, sess, 0, own), Some(Join::NewSession));
        assert_eq!(t.joining(pi, sess | group, 0, own), None);
    }

    /// After an exec (5c) the session and the exit place of the old image
    /// name no record, those of the new one do, and the identity of either
    /// names the same record; the PID stays.
    #[test]
    fn an_exec_moves_the_session_and_the_identity() {
        let mut t = Records::<u32>::new();
        let live = add(&mut t).unwrap();
        let i = at(live);
        t.get_mut(i).unwrap().image = 2;
        assert_eq!(t.find(live.raw()), None, "the old image's session");
        assert_eq!(t.find_exit(live.exit()), None, "the old image's end");
        assert_eq!(t.find(live.raw_at(2)), Some(i));
        assert_eq!(t.session_label(i), Some(live.raw_at(2)));
        assert_eq!(t.find_exit(live.exit_at(2)), Some(i));
        assert_eq!(
            t.find_identity(live.identity()),
            None,
            "the old image's identity"
        );
        assert_eq!(t.find_identity(live.identity_at(2)), Some(i));
        assert_eq!(t.find_loader(live.loader_at(3)), Some(i));
        assert_eq!(t.find_pid(live.pid()), Some(i));
    }
    #[test]
    fn limits_privilege_infinity_noop_and_failure_are_atomic() {
        use proto_process::{CORE, FSIZE, Limit, NOFILE};
        let mut records = Records::<u32>::new();
        let parent = add(&mut records).unwrap();
        let i = parent.index as usize;
        let initial = records.get(i).unwrap().limits;
        records.get_mut(i).unwrap().credentials.euid = 1000;
        assert_eq!(
            records.set_limit(
                i,
                NOFILE,
                Limit {
                    soft: 1024,
                    hard: 1025,
                },
                1
            ),
            Err(proto_process::PERMISSION)
        );
        assert_eq!(records.get(i).unwrap().limits, initial);
        assert_eq!(
            records.set_limit(i, NOFILE, Limit { soft: 17, hard: 16 }, 1),
            Err(proto_process::INVALID)
        );
        assert_eq!(records.get(i).unwrap().limits, initial);
        assert_eq!(
            records.set_limit(
                i,
                NOFILE,
                initial.values[NOFILE],
                proto_process::GENERATION_DEAD - 1
            ),
            Ok(false)
        );
        assert_eq!(
            records.set_limit(
                i,
                NOFILE,
                Limit {
                    soft: 16,
                    hard: 1024
                },
                proto_process::GENERATION_DEAD - 1
            ),
            Err(proto_process::AGAIN)
        );
        assert_eq!(records.get(i).unwrap().limits, initial);
        records.get_mut(i).unwrap().credentials.euid = 0;
        for resource in [NOFILE, FSIZE, CORE] {
            let infinity = Limit {
                soft: u64::MAX,
                hard: u64::MAX,
            };
            let finite = Limit { soft: 16, hard: 16 };
            records.set_limit(i, resource, finite, 1).unwrap();
            assert_eq!(records.set_limit(i, resource, infinity, 1), Ok(true));
            assert_eq!(records.get(i).unwrap().limits.values[resource], infinity);
            assert_eq!(records.set_limit(i, resource, infinity, 1), Ok(false));
        }
        let inherited = records.get(i).unwrap().limits;
        let child = child(&mut records, parent);
        let ci = child.index as usize;
        assert_eq!(records.get(ci).unwrap().limits, inherited);
        records
            .set_limit(ci, NOFILE, Limit { soft: 16, hard: 16 }, 1)
            .unwrap();
        assert_eq!(records.get(i).unwrap().limits, inherited);
    }
    #[test]
    fn groups_are_the_superusers_to_set_and_a_child_takes_them() {
        use proto_process::Groups;
        let mut records = Records::<u32>::new();
        let parent = add(&mut records).unwrap();
        let i = parent.index as usize;
        let mut nobody = Groups::EMPTY;
        nobody.count = 1;
        nobody.ids[0] = 65534;
        let before = records.get(i).unwrap().groups;
        records.get_mut(i).unwrap().credentials.euid = 1000;
        assert_eq!(
            records.set_groups(i, nobody, 1),
            Err(proto_process::PERMISSION)
        );
        assert_eq!(records.get(i).unwrap().groups, before);
        records.get_mut(i).unwrap().credentials.euid = 0;
        let mut bad = nobody;
        bad.ids[1] = 7;
        assert_eq!(records.set_groups(i, bad, 1), Err(proto_process::INVALID));
        assert_eq!(
            records.set_groups(i, nobody, proto_process::GENERATION_DEAD - 1),
            Err(proto_process::AGAIN)
        );
        assert_eq!(records.get(i).unwrap().groups, before);
        assert_eq!(records.set_groups(i, nobody, 1), Ok(true));
        assert_eq!(records.get(i).unwrap().groups, nobody);
        assert_eq!(records.set_groups(i, nobody, 1), Ok(false));
        let child = child(&mut records, parent);
        assert_eq!(records.get(child.index as usize).unwrap().groups, nobody);
        assert_eq!(records.set_groups(i, Groups::EMPTY, 1), Ok(true));
        assert_eq!(records.get(i).unwrap().groups, Groups::EMPTY);
    }
    #[test]
    fn memlock_is_the_records_own_and_a_child_takes_it() {
        use proto_process::{Limit, MEMLOCK};
        let mut records = Records::<u32>::new();
        let parent = add(&mut records).unwrap();
        let i = parent.index as usize;
        let limits = records.get(i).unwrap().limits;
        let set = Limit { soft: 10, hard: 20 };
        records.get_mut(i).unwrap().credentials.euid = 1000;
        // Lowering the hard limit is every process's; raising it is the
        // superuser's.
        assert_eq!(records.set_limit(i, MEMLOCK, set, 1), Ok(false));
        assert_eq!(records.get(i).unwrap().memlock, set);
        assert_eq!(
            records.set_limit(i, MEMLOCK, Limit { soft: 5, hard: 21 }, 1),
            Err(proto_process::PERMISSION)
        );
        assert_eq!(records.get(i).unwrap().memlock, set);
        // The other limits, which services read, stay as they were.
        assert_eq!(records.get(i).unwrap().limits, limits);
        let child = child(&mut records, parent);
        assert_eq!(records.get(child.index as usize).unwrap().memlock, set);
        records.get_mut(i).unwrap().credentials.euid = 0;
        let raised = Limit { soft: 5, hard: 21 };
        assert_eq!(records.set_limit(i, MEMLOCK, raised, 1), Ok(false));
        assert_eq!(records.get(i).unwrap().memlock, raised);
        assert_eq!(records.get(child.index as usize).unwrap().memlock, set);
    }
    #[test]
    fn child_inherits_groups_finite_limits_and_the_original_expenditure_root() {
        let mut records = Records::<u32>::new();
        let parent = add(&mut records).unwrap();
        let i = parent.index as usize;
        let mut groups = proto_process::Groups::EMPTY;
        groups.count = proto_process::SUPPLEMENTARY_MAX as u32;
        groups.ids = [42; proto_process::SUPPLEMENTARY_MAX];
        let limits = proto_process::ResourceLimits::initial(3 * 1024 * 1024);
        let root = records.get(i).unwrap().root;
        records.get_mut(i).unwrap().groups = groups;
        records.get_mut(i).unwrap().limits = limits;
        let child = child(&mut records, parent);
        let child = records.get(child.index as usize).unwrap();
        assert_eq!(child.groups, groups);
        assert_eq!(child.limits, limits);
        assert_eq!(child.root, root);
        assert_ne!(child.label.pid(), root.pid);
        assert_eq!(limits.values[proto_process::NOFILE].soft, 1024);
        // Every limit a program starts with is finite but the size of a file.
        assert!(limits.values.iter().enumerate().all(|(resource, l)| {
            l.soft <= l.hard && (l.hard == u64::MAX) == (resource == proto_process::FSIZE)
        }));
    }
}

#[cfg(test)]
mod serials_tests {
    use super::*;

    fn name(text: &[u8]) -> [u8; proto_process::NAME_LEN] {
        let mut n = [0; proto_process::NAME_LEN];
        n[..text.len()].copy_from_slice(text);
        n
    }

    #[test]
    fn only_the_superuser_and_the_record_of_traced_may_ask_for_serials() {
        let user = name(b"sh");
        assert!(may_ask_serials(&Credentials::ROOT, 5, 1, &user));
        assert!(!may_ask_serials(&Credentials::NOBODY, 5, 5, &user));
        let mut other = Credentials::ROOT;
        other.euid = 1000;
        assert!(!may_ask_serials(&other, 5, 1, &user));
        // The record of init's table named traced (its root is itself) runs as nobody.
        assert!(may_ask_serials(
            &Credentials::NOBODY,
            5,
            5,
            &name(b"traced")
        ));
        // A child that a user program named traced took its parent's root.
        assert!(!may_ask_serials(
            &Credentials::NOBODY,
            9,
            5,
            &name(b"traced")
        ));
        assert!(!may_ask_serials(
            &Credentials::NOBODY,
            5,
            5,
            &name(b"traced2")
        ));
    }
}
