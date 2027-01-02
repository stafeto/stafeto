// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The growth of a file by a gap, in steps (stafeto#1671).
//!
//! `ftruncate` upwards and a write past the end put zeros between the old end and the new place,
//! and littlefs writes them in one call, as long as the gap is. With no limit on the size of a file
//! that call would hold the only worker for as long as a user likes. A gap longer than one slice is
//! therefore filled in steps: the job stays in the queue, each of its runs appends at most
//! `GROW_SLICE` bytes of zeros and puts it at the end of the queue, and the jobs that came meanwhile
//! run between. When the gap is left to at most nothing, the job runs as any other.
//!
//! While a file grows, every other job on it waits (a read, a write, a sync, the last close), and a
//! STAT or FSTAT answers the old size, so no program sees a size in between. An unlink and a rename of
//! the file, or over it, run between two steps (stafeto#1702): the layer service makes every change of a
//! name one at a time, and one that waited would hold all of them. The handle of the file follows its name
//! (`move_node`). An open with truncation that the layer service makes for a program is told to come
//! again, since the thread that sends it serves every program (`grow_refuses`). Nothing commits a size in
//! between: after a kill of the service or a cut of the power the file has
//! its old size. A growth that cannot go
//! on (no room left, the device failed, the session went, the service stops) cuts the file back to
//! its old size, and so does an error of the request that runs after the last step (`grow_end`).

use super::*;

/// The bytes of zeros one step appends.
pub const GROW_SLICE: u32 = (p::CELL_BYTES / 4) as u32;

const ZEROS: [u8; BLOCK] = [0; BLOCK];

/// A growth that is under way, on its node.
#[derive(Clone, Copy)]
pub(super) struct Grow {
    pub job: usize,
    pub owner: u64,
    /// The size the file had.
    pub from: u32,
    /// The file held writes not yet synced when the growth began.
    pub dirty: bool,
    /// The last step ran: the request the growth was for is next, and sees the size it has now.
    pub done: bool,
}

/// What `Server::grow_step` leaves to the caller.
pub enum Growth {
    /// The job runs now.
    Run,
    /// A step ran: the job goes to the end of the queue.
    More,
    /// The growth was given up: this is the answer.
    Refused(Status),
}

/// What a request would grow: the node, the description and where its end has to be.
struct Target {
    ni: usize,
    caller: Caller,
    to: u64,
    /// The bytes of the block the request writes there first, 0 for a truncation.
    bytes: u64,
}

impl Server {
    /// One step of the growth the request of `job` needs, if it needs any.
    pub fn grow_step<D: Device>(
        &mut self,
        fs: &mut Fs<'_, D>,
        owner: u64,
        request: &[u8],
        job: usize,
        stopping: bool,
    ) -> Growth {
        // A growth runs outside `handle`: a job that walked in steps reads its tables here too.
        self.deep.in_hand = self.deep.job == Some(job);
        if self.grow_refuses(owner, request, job) {
            return Growth::Refused(p::code(p::WALKING));
        }
        if cfg!(feature = "break-grow-whole") {
            return Growth::Run;
        }
        let going = self.grown_for(owner, job);
        let target = self.grow_target(fs, owner, request);
        let Some(t) = target.filter(|t| going.is_none_or(|ni| ni == t.ni)) else {
            if let Some(ni) = going {
                self.grow_abort(fs, ni);
            }
            return Growth::Run;
        };
        let file = File(self.nodes[t.ni].slot);
        let Ok(size) = fs.size(file) else {
            if let Some(ni) = going {
                self.grow_abort(fs, ni);
            }
            return Growth::Run;
        };
        if going.is_none() {
            // A short gap is one step's work. What the request would refuse anyway, or cannot take
            // the room for, it refuses itself.
            if t.to.saturating_sub(size) <= u64::from(GROW_SLICE)
                || self.nodes[t.ni].grow.is_some()
                || self.nodes[t.ni].tail_err.is_some()
            {
                return Growth::Run;
            }
        }
        // The last step left nothing to grow, and the request runs now. Its answer ends the growth
        // (`grow_end`): other files took blocks between the steps, and the device may refuse it.
        if t.to <= size {
            if let Some(grow) = &mut self.nodes[t.ni].grow {
                grow.done = true;
            }
            return Growth::Run;
        }
        if stopping {
            self.grow_abort(fs, t.ni);
            return Growth::Refused(Status::Kernel(abi::Error::BadState));
        }
        // The room for the rest of the gap: other files took blocks between the steps.
        let rest = t.to - size;
        let room = match self.room_bytes(fs, &t.caller) {
            Ok(room) => room,
            Err(status) => {
                self.grow_abort(fs, t.ni);
                return Growth::Refused(status);
            }
        };
        let blocked = self.window_blocked(fs, true);
        if rest.saturating_add(t.bytes) > room || blocked {
            if going.is_none() {
                return Growth::Run;
            }
            let walks = blocked
                || self
                    .walk_for(fs, blocks_of((rest + t.bytes).saturating_sub(room)))
                    .unwrap_or_default();
            self.grow_abort(fs, t.ni);
            if walks {
                self.note_walking(fs);
                return Growth::Refused(p::code(p::WALKING));
            }
            return Growth::Refused(p::code(p::NO_SPACE));
        }
        let Ok(from) = u32::try_from(size) else {
            return Growth::Run;
        };
        if going.is_none() {
            let dirty = self.nodes[t.ni].unsynced;
            self.nodes[t.ni].grow = Some(Grow {
                job,
                owner,
                from,
                dirty,
                done: false,
            });
        }
        if let Err(status) = self.grow_slice(fs, t.ni, from, t.to) {
            self.grow_abort(fs, t.ni);
            return Growth::Refused(status);
        }
        Growth::More
    }

    /// Appends at most `GROW_SLICE` bytes of zeros at `at`, the end of the file of `ni`.
    fn grow_slice<D: Device>(
        &mut self,
        fs: &mut Fs<'_, D>,
        ni: usize,
        at: u32,
        to: u64,
    ) -> Res<()> {
        let file = self.place(fs, ni, at)?;
        let mut left = (to - u64::from(at)).min(u64::from(GROW_SLICE)) as usize;
        let mut pos = at;
        self.nodes[ni].at = None;
        if !cfg!(feature = "break-grow-walk-blind") {
            self.mark_unsynced(ni);
        }
        while left > 0 {
            let n = volume(fs.write(file, &ZEROS[..left.min(ZEROS.len())]))?;
            if n == 0 {
                return Err(p::code(p::NO_SPACE));
            }
            left -= n;
            pos += n as u32;
        }
        self.nodes[ni].at = Some(pos);
        Ok(())
    }

    /// The growth of the node `ni`, if one is under way, is given up: the file gets its old size.
    pub(super) fn grow_abort<D: Device>(&mut self, fs: &mut Fs<'_, D>, ni: usize) {
        let Some(grow) = self.nodes[ni].grow.take() else {
            return;
        };
        self.nodes[ni].at = None;
        self.mark_unsynced(ni);
        if fs.truncate(File(self.nodes[ni].slot), grow.from).is_err() {
            // The old size cannot be had back.
            self.give_up(fs, ni, grow);
        }
    }

    /// The growing file `ni` lost its entry (`move_node`).
    pub(super) fn grow_lose<D: Device>(&mut self, fs: &mut Fs<'_, D>, ni: usize) {
        if let Some(grow) = self.nodes[ni].grow.take() {
            self.give_up(fs, ni, grow);
        }
    }

    /// The file is closed with no commit, and the node answers IO.
    fn give_up<D: Device>(&mut self, fs: &mut Fs<'_, D>, ni: usize, grow: Grow) {
        self.nodes[ni].at = None;
        let _ = fs.discard(File(self.nodes[ni].slot));
        self.nodes[ni].broken = true;
        // It has no handle that could hold a tail, for which a walk would wait.
        self.tail_done(ni);
        // What its windows show of the writes since the last sync is gone with them.
        self.invalidate(ni);
        // The writes before the growth go with the file's uncommitted state.
        self.nodes[ni].discarded = grow.dirty && !cfg!(feature = "break-grow-discard-silent");
    }

    /// Whether `request` is an open with truncation, made for a program by the layer service, of a file
    /// that another job grows. It is told WALKING, which the program's layer answers by asking again after
    /// a pause; no walk is owed for it.
    pub(super) fn grow_refuses(&self, owner: u64, request: &[u8], job: usize) -> bool {
        if cfg!(feature = "break-grow-trunc-held") {
            return false;
        }
        let mut r = Reader::new(request);
        let Ok(header) = Header::read(&mut r) else {
            return false;
        };
        // The layer service opens for a program with OPEN_INTO, a place of the program's own, and
        // with OPEN with `FOR_PROGRAM`, a pass for it.
        const OF_A_PROGRAM: u32 = p::TRUNCATE | p::FOR_PROGRAM;
        let cuts = match Method::from_number(header.method) {
            Some(Method::Open) => {
                p::read_open(r).is_ok_and(|(f, _, _)| f & OF_A_PROGRAM == OF_A_PROGRAM)
            }
            Some(Method::OpenInto) => {
                p::read_open_into(r).is_ok_and(|into| into.flags & p::TRUNCATE != 0)
            }
            _ => false,
        };
        if header.version != p::VERSION || !cuts {
            return false;
        }
        self.flush_of(owner, request)
            .into_iter()
            .flatten()
            .any(|(ni, _)| self.nodes[ni].grow.is_some_and(|g| g.job != job))
    }

    /// The request of `job` was answered with `reply`: after an error the growth made for it is
    /// given up, so that a request that failed leaves the old size.
    /// The end of the lease of a call gives it up by itself, before its `SYNC` (`lease_lapse`).
    pub fn grow_end<D: Device>(
        &mut self,
        fs: &mut Fs<'_, D>,
        owner: u64,
        job: usize,
        reply: &[u8],
    ) {
        let Some(ni) = self.grown_for(owner, job) else {
            return;
        };
        if reply.starts_with(&[0; 4]) || cfg!(feature = "break-grow-kept") {
            self.nodes[ni].grow = None;
        } else {
            self.grow_abort(fs, ni);
        }
    }

    /// The node that grows, or has grown, for `job` of the session `owner`.
    pub(super) fn grown_for(&self, owner: u64, job: usize) -> Option<usize> {
        self.nodes
            .iter()
            .position(|n| n.used && n.grow.is_some_and(|g| g.job == job && g.owner == owner))
    }

    /// Every growth is given up (the service stops).
    pub fn grows_abort<D: Device>(&mut self, fs: &mut Fs<'_, D>) {
        for ni in 0..self.nodes.len() {
            if self.nodes[ni].used {
                self.grow_abort(fs, ni);
            }
        }
    }

    /// The growth of the session `owner` is given up (the session goes).
    pub(super) fn grow_end_of<D: Device>(&mut self, fs: &mut Fs<'_, D>, owner: u64) {
        for ni in 0..self.nodes.len() {
            if self.nodes[ni].used && self.nodes[ni].grow.is_some_and(|g| g.owner == owner) {
                self.grow_abort(fs, ni);
            }
        }
    }

    /// Whether a file grows.
    pub(super) fn growing(&self) -> bool {
        self.nodes.iter().any(|n| n.used && n.grow.is_some())
    }

    /// The end the request would give a file it may write, when that is past the end it has.
    fn grow_target<D: Device>(
        &mut self,
        fs: &mut Fs<'_, D>,
        owner: u64,
        request: &[u8],
    ) -> Option<Target> {
        let mut r = Reader::new(request);
        let header = Header::read(&mut r).ok()?;
        if header.version != p::VERSION || self.refused || !fs.is_mounted() || self.walking {
            return None;
        }
        let method = Method::from_number(header.method)?;
        let si = self
            .sessions
            .iter()
            .position(|s| s.used && s.label == owner)?;
        let caller = self.sessions[si].binding.caller()?;
        // The description, the offset the request names (None: the position, or the end) and
        // whether it writes bytes there.
        let (di, offset, lease, bytes) = match method {
            Method::Truncate => {
                let di = self.find(si, r.u32().ok()?).ok()?;
                (di, Some(r.u64().ok()?), None, 0)
            }
            Method::Write => {
                let di = self.find(si, r.u32().ok()?).ok()?;
                (r.left() > 0).then_some(())?;
                (di, None, None, r.left())
            }
            Method::Pwrite => {
                let di = self.find(si, r.u32().ok()?).ok()?;
                let offset = r.u64().ok()?;
                (r.left() > 0).then_some(())?;
                (di, Some(offset), None, r.left())
            }
            Method::WriteFrom | Method::PwriteFrom => {
                let part = p::read_part(method, r).ok()?.part;
                (part.count > 0).then_some(())?;
                let offset = (method == Method::PwriteFrom).then_some(part.offset);
                if part.lease == 0 {
                    (
                        self.find(si, part.handle).ok()?,
                        offset,
                        None,
                        part.count as usize,
                    )
                } else {
                    let lease::Number::Live(slot) = self.lease_lookup(part.lease) else {
                        return None;
                    };
                    let l = &self.leases[slot];
                    if l.owner != owner || !l.write {
                        return None;
                    }
                    (
                        usize::from(l.description),
                        offset,
                        Some(slot),
                        part.count as usize,
                    )
                }
            }
            _ => return None,
        };
        let d = &self.descriptions[di];
        if d.kind != Kind::File || !d.write {
            return None;
        }
        let ni = usize::from(d.object);
        if self.nodes[ni].broken {
            return None;
        }
        let append = offset.is_none()
            && match lease {
                Some(slot) => self.leases[slot].append,
                None => d.append,
            };
        if append {
            return None;
        }
        let to = offset.unwrap_or(u64::from(d.pos));
        // What no file may reach the request answers itself: the largest size, then the limit of
        // the caller (a write stops short at it, `ftruncate` refuses).
        let past = if method == Method::Truncate {
            to > p::FILE_MAX || to > caller.fsize_limit
        } else {
            to >= p::FILE_MAX.min(caller.fsize_limit)
        };
        (!past).then_some(Target {
            ni,
            caller,
            to,
            bytes: bytes.min(BLOCK) as u64,
        })
    }
}
