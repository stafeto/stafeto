// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Suspension, wait reports and signals of newly orphaned groups.
use super::*;
use core::sync::atomic::Ordering;
use proto_process::{PAGE_NOCLDSTOP, SIGCONT, SIGHUP, SIGTSTP, SIGTTIN, SIGTTOU};

impl Processes {
    pub(super) fn can_generate_job(&self, target: usize, signal: u8) -> bool {
        let Some(r) = self.records.get(target) else {
            return false;
        };
        if signal == SIGCONT {
            r.stop_epoch.checked_add(8).is_some()
        } else if matches!(signal, SIGSTOP | SIGTSTP | SIGTTIN | SIGTTOU) {
            r.cont_epoch.checked_add(2).is_some()
        } else {
            true
        }
    }

    pub(super) fn generate_job(&mut self, target: usize, signal: u8) -> Option<u64> {
        let page = self.pages.page(target)?;
        let r = self.records.get_mut(target)?;
        let ticket = signals::generation(&mut r.stop_epoch, &mut r.cont_epoch, page, signal)?;
        if signal == SIGSTOP {
            self.stop_process(target, signal)
        } else if signal == SIGCONT {
            self.continue_process(target)
        }
        Some(ticket)
    }

    pub(super) fn stop_process(&mut self, target: usize, signal: u8) {
        let r = self.records.get(target).expect("a stop target");
        if matches!(r.state, State::Zombie(_)) || r.stopped.is_some() {
            return;
        }
        // A record whose loader has not taken its program yet (LOADING, or
        // Ready and waiting for Take) stops when the loader has: its loader
        // is a thread of the process, and a stopped one would hold its
        // place for as long as the stop lasts.
        let deferred = r.state == State::Loading || self.waits_for_take(target);
        if !deferred && control_process(&r.process, true, r.ceiling).is_err() {
            return;
        }
        self.records.set_stopped(target, Some(signal));
        self.records
            .get_mut(target)
            .expect("a stop target")
            .deferred_stop = deferred;
        if !deferred {
            self.child_report(target, Some(signal))
        }
    }

    /// Whether the loader of the record in `index` has its commit and has
    /// not taken yet: its place is Ready.
    fn waits_for_take(&self, index: usize) -> bool {
        self.loaders.waits_for_take(index)
    }

    /// The stop that waited for Take takes effect: the loader took its
    /// program and its place is free.
    pub(super) fn apply_deferred_stop(&mut self, child: usize) {
        let Some(r) = self.records.get_mut(child) else {
            return;
        };
        let Some(signal) = r.stopped else {
            return;
        };
        let report = core::mem::take(&mut r.deferred_stop);
        // A stop that did not happen is not reported, and the record runs.
        if control_process(&r.process, true, r.ceiling).is_err() {
            self.records.set_stopped(child, None);
            return;
        }
        if report {
            self.child_report(child, Some(signal));
        }
    }

    fn continue_process(&mut self, target: usize) {
        let r = self.records.get(target).expect("a continue target");
        if matches!(r.state, State::Zombie(_)) || r.stopped.is_none() {
            return;
        }
        let deferred = r.deferred_stop;
        if !deferred && control_process(&r.process, false, r.ceiling).is_err() {
            return;
        }
        self.records.set_stopped(target, None);
        self.records
            .get_mut(target)
            .expect("a continue target")
            .deferred_stop = false;
        if !deferred {
            self.child_report(target, None)
        }
    }

    pub(super) fn child_report(&mut self, child: usize, signal: Option<u8>) {
        let r = self.records.get(child).expect("a reported child");
        let (parent, pid, uid) = (r.parent_index, r.label.pid(), r.credentials.uid);
        self.records.report(child, signal);
        let Some(parent) = parent.map(usize::from) else {
            return;
        };
        self.tell(parent, child);
        if self
            .pages
            .page(parent)
            .is_some_and(|p| p.flags.load(Ordering::Acquire) & PAGE_NOCLDSTOP != 0)
        {
            return;
        }
        self.signal(
            parent,
            SIGCHLD,
            Info {
                code: if signal.is_some() {
                    proto_process::CLD_STOPPED
                } else {
                    proto_process::CLD_CONTINUED
                },
                pid,
                uid,
                status: i32::from(signal.unwrap_or(SIGCONT)),
                value: 0,
            },
        );
    }

    pub(super) fn signal_generation(&mut self, index: usize, r: &mut Request<'_>) -> Answer {
        let mut body = r.body();
        let (Ok(signal), Ok(())) = (body.u32(), body.finish()) else {
            return Answer::Status(Status::BadSize);
        };
        let Ok(signal) = u8::try_from(signal) else {
            return refuse(proto_process::INVALID);
        };
        if signal != SIGSTOP && proto_process::job::class(signal).is_none() {
            return refuse(proto_process::INVALID);
        }
        let Some(ticket) = self.generate_job(index, signal) else {
            return refuse(proto_process::AGAIN);
        };
        if r.reply()
            .u32(0)
            .and_then(|()| r.reply().u64(ticket))
            .is_err()
        {
            return Answer::Status(Status::BadSize);
        }
        Answer::Reply(Outgoing::new())
    }

    /// Only the current image can return its assignment. The service remains
    /// the sole publisher of process information, including this slow path.
    pub(super) fn return_signal(&mut self, index: usize, r: &mut Request<'_>) -> Answer {
        let mut body = r.body();
        let (Ok(signal), Ok(ticket), Ok(code), Ok(pid), Ok(uid), Ok(status), Ok(value), Ok(())) = (
            body.u32(),
            body.u64(),
            body.u32(),
            body.u32(),
            body.u32(),
            body.u32(),
            body.u64(),
            body.finish(),
        ) else {
            return Answer::Status(Status::BadSize);
        };
        let Ok(signal) = u8::try_from(signal) else {
            return refuse(proto_process::INVALID);
        };
        let highest = if cfg!(feature = "break-return-standard-only") {
            31
        } else {
            SIGNAL_MAX
        };
        if !(1..=highest).contains(&signal)
            || matches!(signal, proto_process::SIGKILL | proto_process::SIGSTOP)
            || (proto_process::job::class(signal).is_none() && ticket != 0)
        {
            return refuse(proto_process::INVALID);
        }
        let Some(page) = self.pages.page(index) else {
            return refuse(proto_process::NO_PROCESS);
        };
        let info = Info {
            code: code as i32,
            pid,
            uid,
            status: status as i32,
            value,
        };
        if proto_process::job::class(signal).is_none() {
            return if self.take_back(index, signal, info) {
                Answer::Status(Status::Ok)
            } else {
                refuse(proto_process::AGAIN)
            };
        }
        if signals::return_signal(page, signal, ticket, info) == Some(Posted::Pending) {
            self.request_router(index);
        }
        Answer::Status(Status::Ok)
    }

    pub(super) fn stop_self(&mut self, index: usize, r: &mut Request<'_>) -> Answer {
        let mut body = r.body();
        let (Ok(signal), Ok(ticket), Ok(())) = (body.u32(), body.u64(), body.finish()) else {
            return Answer::Status(Status::BadSize);
        };
        let Ok(signal) = u8::try_from(signal) else {
            return refuse(proto_process::INVALID);
        };
        if !matches!(signal, SIGTSTP | SIGTTIN | SIGTTOU) {
            return refuse(proto_process::INVALID);
        }
        let record = self.records.get(index).expect("the calling image");
        if record.stop_epoch == ticket && self.records.orphaned(record.pgid) == Some(false) {
            self.stop_process(index, signal);
        }
        Answer::Status(Status::Ok)
    }

    /// One bounded step. HUP completes its group walk before CONT starts.
    pub(super) fn orphan_step(&mut self) {
        if self.orphan_walk.is_none() {
            let Some(group) = self.records.take_orphan() else {
                return;
            };
            self.orphan_walk = Some((group, Walk::new(Target::Group(group), RECORDS), false));
        }
        let (group, mut walk, continuing) = self.orphan_walk.take().expect("an orphan walk");
        match walk.step(&self.records) {
            Step::Found(target) => {
                self.deliver_terminal(target, if continuing { SIGCONT } else { SIGHUP });
            }
            Step::Looked => {}
            Step::Done if continuing => return,
            Step::Done => {
                self.orphan_walk = Some((group, Walk::new(Target::Group(group), RECORDS), true));
                return;
            }
        }
        self.orphan_walk = Some((group, walk, continuing));
    }
}

/// Ends the process of a record with the level `target` (0: a process whose
/// image never ran, at the level of the caller's cleanup). The kernel refuses
/// neither (`orders::level`); a process that has ended already is no error.
pub(super) fn end_process(process: &Handle<Process>, target: u8) {
    let level = if target == 0 {
        0
    } else {
        orders::level(target)
    };
    if let Err(e) = sys::process_kill_at(process, level) {
        rt::println!("posix-process: a process was not ended ({e:?})");
    }
}

/// Stops or continues the process of a record with the level `target`. A
/// process that has ended answers BAD_STATE; the kernel has no other refusal
/// for this call (`orders::level`), and one would be said here.
pub(super) fn control_process(
    process: &Handle<Process>,
    suspend: bool,
    target: u8,
) -> Result<(), rt::abi::Error> {
    let done = sys::process_control(process, suspend, orders::level(target));
    if let Err(e) = done
        && e != rt::abi::Error::BadState
    {
        rt::println!("posix-process: a stop or continue was refused ({e:?})");
    }
    done
}

/// Sets the level of a thread of the service. Every level it sets is under
/// the ceiling of its process, which the kernel checks; a refusal is said.
pub(super) fn set_level(thread: &Handle<Thread>, level: u8) {
    if let Err(e) = sys::thread_set_priority(thread, level, abi::Policy::Fifo) {
        rt::println!("posix-process: the level {level} of a thread was refused ({e:?})");
    }
}
