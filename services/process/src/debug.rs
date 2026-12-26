// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Who may open a debug session on whom (`Method::Debug`, feature `debug`).
//! The kernel gives a session to the creator of a process, which the service
//! is for every program; this module is the whole of its consent.

use crate::records::{Records, State};
use proto_process::RECORDS;

/// The sessions the service pays for at once, one for each caller.
pub const SESSIONS_MAX: usize = 4;
/// What the service keeps out of the pool of the children's quotas for them:
/// the sessions, their notices and what is left of targets that ended.
pub const RESERVE: u64 = SESSIONS_MAX as u64 * 8 * 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Not the superuser; a target the caller's line runs through; a program
    /// that init started.
    Permission,
    NoProcess,
    /// The target takes a new image: ask again.
    Again,
    /// The caller has a session already, or the service has its fill.
    Full,
}

/// The record of `pid`, if the record in `caller` may debug it. `busy` says
/// that a loader works on a record or that its exec waits.
///
/// Refused targets: the caller, every process above it (a stop of one of them
/// may hold the line to the debugger), every member of its process group, and
/// every program that init started, which is the root of its own expenditure.
/// What such a program starts with fork or posix_spawn takes its parent's
/// root and may be debugged.
pub fn target<P>(
    records: &Records<P>,
    caller: usize,
    pid: u32,
    busy: impl Fn(usize) -> bool,
) -> Result<usize, Refusal> {
    let asker = records.get(caller).ok_or(Refusal::Permission)?;
    if asker.credentials.words()[1] != 0 && !cfg!(feature = "break-debug-any-uid") {
        return Err(Refusal::Permission);
    }
    let index = records.find_pid(pid).ok_or(Refusal::NoProcess)?;
    let record = records.get(index).ok_or(Refusal::NoProcess)?;
    if matches!(record.state, State::Zombie(_)) {
        return Err(Refusal::NoProcess);
    }
    let mut above = Some(caller);
    for _ in 0..RECORDS {
        let Some(at) = above else { break };
        if at == index && !cfg!(feature = "break-debug-ancestor") {
            return Err(Refusal::Permission);
        }
        above = records
            .get(at)
            .and_then(|r| r.parent_index)
            .map(usize::from);
    }
    if record.pgid == asker.pgid && !cfg!(feature = "break-debug-group") {
        return Err(Refusal::Permission);
    }
    let by_init =
        record.root.pid == record.label.pid() && record.root.generation == record.label.generation;
    if by_init && !cfg!(feature = "break-debug-init-started") {
        return Err(Refusal::Permission);
    }
    let between = record.state == State::Loading || busy(index);
    if between && !cfg!(feature = "break-debug-loading") {
        return Err(Refusal::Again);
    }
    Ok(index)
}

/// What the Take of a new image does for a record that asked to stand at it
/// (`Method::StopAtImage`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtImage {
    Nothing,
    /// Stop it as SIGSTOP does, with the report to its parent.
    Stop,
    /// It stands already: its parent hears of it once more.
    Report(u8),
}

/// Takes the mark of the record in `index`, whose loader has handed its image
/// over. `reported` says that the stop which waited for this sends its report.
/// A record of an orphaned group is left to run: nobody would continue it.
pub fn at_image<P>(records: &mut Records<P>, index: usize, reported: bool) -> AtImage {
    let Some(record) = records.get_mut(index) else {
        return AtImage::Nothing;
    };
    if !core::mem::take(&mut record.stop_at_image) || cfg!(feature = "break-debug-stop-at-image") {
        return AtImage::Nothing;
    }
    let (pgid, stopped) = (record.pgid, record.stopped);
    match stopped {
        Some(_) if reported => AtImage::Nothing,
        Some(signal) => AtImage::Report(signal),
        None if records.orphaned(pgid) != Some(false)
            && !cfg!(feature = "break-debug-stop-orphan") =>
        {
            AtImage::Nothing
        }
        None => AtImage::Stop,
    }
}

/// The image of a process that holds a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Holder {
    index: usize,
    generation: u32,
    image: u32,
}

/// The sessions in use. A slot belongs to the caller: it is free once the
/// caller has ended or taken a new image, when its handles are closed. The
/// end of a target leaves it, since the caller still holds the session.
#[derive(Default)]
pub struct Sessions {
    held: [Option<Holder>; SESSIONS_MAX],
}

fn holder<P>(records: &Records<P>, index: usize) -> Option<Holder> {
    let record = records.get(index)?;
    (!matches!(record.state, State::Zombie(_))).then_some(Holder {
        index,
        generation: record.label.generation,
        image: record.image,
    })
}

impl Sessions {
    pub const fn new() -> Self {
        Self {
            held: [None; SESSIONS_MAX],
        }
    }

    /// The slot the record in `caller` may take, after freeing those of
    /// callers that are gone.
    pub fn slot<P>(&mut self, records: &Records<P>, caller: usize) -> Result<usize, Refusal> {
        for slot in &mut self.held {
            if slot.is_some_and(|h| holder(records, h.index) != Some(h)) {
                *slot = None;
            }
        }
        let own = holder(records, caller).ok_or(Refusal::Permission)?;
        if self.held.contains(&Some(own)) && !cfg!(feature = "break-debug-second-session") {
            return Err(Refusal::Full);
        }
        self.held
            .iter()
            .position(Option::is_none)
            .or(cfg!(feature = "break-debug-fifth-session").then_some(0))
            .ok_or(Refusal::Full)
    }

    /// Takes `slot` for the record in `caller`, whose session was opened.
    pub fn take<P>(&mut self, records: &Records<P>, caller: usize, slot: usize) {
        self.held[slot] = holder(records, caller);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::Join;
    use proto_process::{Credentials, End};

    fn make(t: &mut Records<u32>, parent: Option<usize>, join: Join) -> usize {
        let label = t.next_label().unwrap();
        let index = t.insert(label, 0, parent, Credentials::ROOT, 31, join);
        t.get_mut(index).unwrap().state = State::Alive;
        index
    }

    fn pid(t: &Records<u32>, index: usize) -> u32 {
        t.get(index).unwrap().label.pid()
    }

    /// init's shell, a session shell, the debugger in its own group, and a
    /// program of the shell in another one.
    fn tree() -> (Records<u32>, [usize; 4]) {
        let mut t = Records::new();
        let launcher = make(&mut t, None, Join::NewSession);
        let shell = make(&mut t, Some(launcher), Join::NewSession);
        let stub = make(&mut t, Some(shell), Join::NewGroup);
        let program = make(&mut t, Some(shell), Join::NewGroup);
        (t, [launcher, shell, stub, program])
    }

    fn ask(t: &Records<u32>, caller: usize, index: usize) -> Result<usize, Refusal> {
        target(t, caller, pid(t, index), |_| false)
    }

    #[test]
    fn the_superuser_debugs_a_program_beside_it_and_nobody_else_does() {
        let (mut t, [_, _, stub, program]) = tree();
        assert_eq!(ask(&t, stub, program), Ok(program));
        // An ordinary account: another user's program, then one of its own.
        t.get_mut(stub).unwrap().credentials = Credentials::NOBODY;
        assert_eq!(ask(&t, stub, program), Err(Refusal::Permission));
        t.get_mut(program).unwrap().credentials = Credentials::NOBODY;
        assert_eq!(ask(&t, stub, program), Err(Refusal::Permission));
    }

    #[test]
    fn the_caller_its_ancestors_and_its_group_are_refused() {
        let (mut t, [launcher, shell, stub, program]) = tree();
        for refused in [stub, shell, launcher] {
            assert_eq!(ask(&t, stub, refused), Err(Refusal::Permission));
        }
        let group = t.get(stub).unwrap().pgid;
        t.get_mut(program).unwrap().pgid = group;
        assert_eq!(ask(&t, stub, program), Err(Refusal::Permission));
    }

    #[test]
    fn a_program_init_started_is_refused_and_its_children_are_not() {
        let (mut t, [_, _, stub, _]) = tree();
        let service = make(&mut t, None, Join::NewSession);
        let child = make(&mut t, Some(service), Join::NewGroup);
        assert_eq!(ask(&t, stub, service), Err(Refusal::Permission));
        assert_eq!(ask(&t, stub, child), Ok(child));
        // An exec keeps the record's identity, and so the refusal.
        t.get_mut(service).unwrap().image += 1;
        assert_eq!(ask(&t, stub, service), Err(Refusal::Permission));
        t.get_mut(child).unwrap().image += 1;
        assert_eq!(ask(&t, stub, child), Ok(child));
    }

    /// The request of an old image reaches no record, so that the rights a
    /// set-ID exec gives are asked by the new image alone.
    #[test]
    fn a_request_of_an_old_image_names_no_caller() {
        let (mut t, [_, _, stub, _]) = tree();
        let old = t.session_label(stub).unwrap();
        assert_eq!(t.find(old), Some(stub));
        t.get_mut(stub).unwrap().image += 1;
        assert_eq!(t.find(old), None);
    }

    #[test]
    fn a_target_between_images_is_asked_again_and_an_ended_one_is_no_process() {
        let (mut t, [_, shell, stub, program]) = tree();
        t.get_mut(program).unwrap().state = State::Loading;
        assert_eq!(ask(&t, stub, program), Err(Refusal::Again));
        t.get_mut(program).unwrap().state = State::Alive;
        let wanted = pid(&t, program);
        assert_eq!(
            target(&t, stub, wanted, |i| i == program),
            Err(Refusal::Again)
        );
        // A parent that only loads a child is free to debug.
        assert_eq!(target(&t, stub, wanted, |i| i == shell), Ok(program));
        t.get_mut(program).unwrap().state = State::Zombie(End::Exited(0));
        assert_eq!(ask(&t, stub, program), Err(Refusal::NoProcess));
        assert_eq!(target(&t, stub, 99_999, |_| false), Err(Refusal::NoProcess));
    }

    #[test]
    fn a_marked_image_stands_once_and_an_unmarked_one_never() {
        let (mut t, [_, _, stub, program]) = tree();
        assert_eq!(at_image(&mut t, program, false), AtImage::Nothing);
        t.get_mut(program).unwrap().stop_at_image = true;
        // The mark is the record's own: a child of it has none.
        let child = make(&mut t, Some(program), Join::NewGroup);
        assert_eq!(at_image(&mut t, child, false), AtImage::Nothing);
        assert_eq!(at_image(&mut t, program, false), AtImage::Stop);
        assert_eq!(at_image(&mut t, program, false), AtImage::Nothing);
        assert_eq!(at_image(&mut t, stub, false), AtImage::Nothing);
    }

    #[test]
    fn a_marked_image_that_stands_already_is_reported_and_not_twice() {
        let (mut t, [_, _, _, program]) = tree();
        for (reported, wanted) in [(false, AtImage::Report(19)), (true, AtImage::Nothing)] {
            let record = t.get_mut(program).unwrap();
            record.stop_at_image = true;
            record.stopped = Some(19);
            assert_eq!(at_image(&mut t, program, reported), wanted);
        }
    }

    #[test]
    fn a_marked_image_of_an_orphaned_group_runs() {
        let mut t = Records::new();
        let alone = make(&mut t, None, Join::NewSession);
        t.get_mut(alone).unwrap().stop_at_image = true;
        assert_eq!(at_image(&mut t, alone, false), AtImage::Nothing);
    }

    #[test]
    fn one_session_for_a_caller() {
        let (mut t, [_, _, stub, program]) = tree();
        let mut s = Sessions::new();
        let slot = s.slot(&t, stub).unwrap();
        s.take(&t, stub, slot);
        assert_eq!(s.slot(&t, stub), Err(Refusal::Full));
        // The target's end frees nothing: the caller holds the session.
        t.get_mut(program).unwrap().state = State::Zombie(End::Exited(0));
        assert_eq!(s.slot(&t, stub), Err(Refusal::Full));
        // A new image of the caller does.
        t.get_mut(stub).unwrap().image += 1;
        assert!(s.slot(&t, stub).is_ok());
    }

    #[test]
    fn four_callers_hold_sessions_and_a_fifth_waits_for_one_of_them() {
        let (mut t, [_, shell, _, _]) = tree();
        let mut s = Sessions::new();
        let callers: Vec<usize> = (0..5)
            .map(|_| make(&mut t, Some(shell), Join::NewGroup))
            .collect();
        for &caller in &callers[..4] {
            let slot = s.slot(&t, caller).unwrap();
            s.take(&t, caller, slot);
        }
        assert_eq!(s.slot(&t, callers[4]), Err(Refusal::Full));
        // A caller that ends gives its slot back.
        t.get_mut(callers[0]).unwrap().state = State::Zombie(End::Exited(0));
        let slot = s.slot(&t, callers[4]).unwrap();
        s.take(&t, callers[4], slot);
    }
}
