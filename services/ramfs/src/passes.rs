// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Passes: an open description on its way in an SCM_RIGHTS message (EXPORT and ADOPT of
//! `proto_fs`). A pass holds one reference of the description, counted as a published descriptor
//! (`fd_refs`), so the locks of the description (OFD locks and `flock`) stay while the message is
//! in flight, and no number of any session names it. ADOPT moves that reference to a number of the
//! adopting session; a pass whose last handle goes unspent gives it up as a close does.
//!
//! The table is small and fixed: `PASSES_MAX` places in all, `PASSES_PER_ROOT` for the process tree
//! (`Fds::root`) that exported. Every operation takes a bounded number of steps.

use crate::storage::{Pin, Root, Token};
use crate::{Fds, Ram, TentativeOpen};
use proto_fs::{BAD_FD, PASS, PASSES_MAX, PASSES_PER_ROOT, TOO_MANY_OPEN_FILES};

/// One unspent pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pass {
    /// The label of its handle.
    pub label: u64,
    /// The description it holds one reference of.
    pub description: Token,
    /// The process tree that made it.
    pub root: Root,
}

/// The unspent passes of the service.
pub struct Passes {
    slots: [Option<Pass>; PASSES_MAX],
    /// The count in the labels given so far: a label is never given twice.
    given: u64,
}

impl Passes {
    pub const fn new() -> Self {
        Self {
            slots: [None; PASSES_MAX],
            given: 0,
        }
    }

    /// The passes that are unspent.
    pub fn count(&self) -> usize {
        self.slots.iter().flatten().count()
    }

    /// Whether the tree `root` may make one more pass: the place of the pass, or the refusal.
    fn room(&self, root: Root) -> Result<usize, u32> {
        let place = self
            .slots
            .iter()
            .position(Option::is_none)
            .ok_or(TOO_MANY_OPEN_FILES)?;
        let mine = self
            .slots
            .iter()
            .flatten()
            .filter(|p| p.root == root)
            .count();
        if mine >= PASSES_PER_ROOT {
            return Err(TOO_MANY_OPEN_FILES);
        }
        Ok(place)
    }

    /// The place a label names, when it is the label of an unspent pass.
    fn place_of(&self, label: u64) -> Option<usize> {
        let place = (label & 511) as usize;
        (proto_fs::is_pass(label) && self.slots.get(place)?.is_some_and(|p| p.label == label))
            .then_some(place)
    }

    /// The unspent pass of `label`.
    pub fn find(&self, label: u64) -> Option<Pass> {
        self.place_of(label).and_then(|place| self.slots[place])
    }

    /// The pass of `label` is spent or given up: it leaves the table.
    pub fn take(&mut self, label: u64) -> Option<Pass> {
        let place = self.place_of(label)?;
        self.slots[place].take()
    }
}

impl Default for Passes {
    fn default() -> Self {
        Self::new()
    }
}

impl Ram<'_> {
    /// EXPORT: the published descriptor `fd` of `fds` as a pass, which holds a reference of its
    /// description. The label the service gives the handle of the pass; TOO_MANY_OPEN_FILES when
    /// the service or the tree has its most, BAD_FD for a number that is not a published
    /// descriptor.
    pub fn export_pass(&mut self, passes: &mut Passes, fds: &Fds, fd: u32) -> Result<u64, u32> {
        let token = self.description_token(fds, fd)?;
        if !self.wides.get(fds).live.get((fd - 3) as usize) {
            return Err(BAD_FD);
        }
        let place = passes.room(fds.root)?;
        let shared = self.descriptions[token.slot as usize]
            .as_mut()
            .ok_or(BAD_FD)?;
        shared.refs = shared.refs.checked_add(1).ok_or(TOO_MANY_OPEN_FILES)?;
        shared.fd_refs += 1;
        passes.given += 1;
        let label = PASS | (passes.given << 9 & !(proto_fs::OWN | 1 << 61)) | place as u64;
        passes.slots[place] = Some(Pass {
            label,
            description: token,
            root: fds.root,
        });
        Ok(label)
    }

    /// ADOPT: the pass of `label` becomes the lowest free number of `fds`, and its reference the
    /// number's. TOO_MANY_OPEN_FILES when the session has no free place, BAD_FD for a label that
    /// is no unspent pass; the pass stays unspent then.
    pub fn adopt_pass(
        &mut self,
        passes: &mut Passes,
        fds: &mut Fds,
        label: u64,
    ) -> Result<TentativeOpen, u32> {
        let pass = passes.find(label).ok_or(BAD_FD)?;
        self.wides.acquire(fds)?;
        let slot = self
            .wides
            .get(fds)
            .free_place()
            .ok_or(TOO_MANY_OPEN_FILES)?;
        // The number is one of the session's places the layer reaches (`SESSION_PLACES`).
        if slot >= crate::numbers::PLACES {
            return Err(TOO_MANY_OPEN_FILES);
        }
        let wide = self.wides.get_mut(fds);
        wide.bind(slot, pass.description.slot as usize);
        wide.live.set(slot);
        passes.take(label);
        Ok(TentativeOpen {
            fd: slot as u32 + 3,
            description: pass.description,
        })
    }

    /// The last copy of the handle of the pass `label` went unspent: its reference is given up as
    /// a close gives one up. The description closes with the last one, and the locks of an owner
    /// that is gone are left to the sweep of the inodes (as for a departed session).
    pub fn drop_pass(&mut self, passes: &mut Passes, label: u64) -> bool {
        let Some(pass) = passes.take(label) else {
            return false;
        };
        let index = pass.description.slot as usize;
        let shared = self.descriptions[index]
            .as_mut()
            .expect("a description held by a pass");
        debug_assert_eq!(shared.generation, pass.description.generation);
        assert!(shared.fd_refs > 0 && shared.refs > 0);
        shared.fd_refs -= 1;
        shared.refs -= 1;
        assert!(shared.fd_refs <= shared.refs);
        if shared.refs == 0 {
            let file = shared.open.file;
            let root = shared.root;
            let token = self.token(file);
            self.descriptions.give_back(index);
            let _ = self.storage.unpin(token, Pin::Fd);
            self.storage.release_description(root);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto_fs::READ_ONLY;

    fn counts(ram: &Ram<'_>, token: Token) -> (u16, u16) {
        let shared = ram.descriptions[token.slot as usize].as_ref().unwrap();
        assert_eq!(shared.generation, token.generation);
        (shared.refs, shared.fd_refs)
    }

    #[test]
    fn a_pass_holds_a_reference_and_the_sender_may_close() {
        let mut ram = Ram::default();
        let mut passes = Passes::new();
        let mut sender = Fds::default();
        let fd = ram.open(&mut sender, "/etc/motd", READ_ONLY).unwrap();
        let token = ram.description_token(&sender, fd).unwrap();
        let label = ram.export_pass(&mut passes, &sender, fd).unwrap();
        assert!(proto_fs::is_pass(label) && !proto_fs::is_layers(label));
        assert_eq!(counts(&ram, token), (2, 2));
        assert_eq!(passes.count(), 1);
        // The sender closes: the description stays open, still named by the pass.
        ram.close(&mut sender, fd).unwrap();
        assert_eq!(counts(&ram, token), (1, 1));
        assert_eq!(ram.open_descriptions(), 1);
        // The receiver adopts it: the pass is spent and the reference is the number's.
        let mut receiver = Fds::default();
        let held = ram.adopt_pass(&mut passes, &mut receiver, label).unwrap();
        assert_eq!(held.description, token);
        assert_eq!(passes.count(), 0);
        assert_eq!(counts(&ram, token), (1, 1));
        let mut bytes = [0; 4];
        assert_eq!(ram.read(&mut receiver, held.fd, &mut bytes), Ok(4));
        assert_eq!(&bytes, b"staf");
        // A second adoption of the same label finds no pass.
        assert_eq!(
            ram.adopt_pass(&mut passes, &mut receiver, label),
            Err(BAD_FD)
        );
        ram.close(&mut receiver, held.fd).unwrap();
        assert_eq!(ram.open_descriptions(), 0);
    }

    #[test]
    fn the_offset_is_shared_by_the_two_sessions() {
        let mut ram = Ram::default();
        let mut passes = Passes::new();
        let mut sender = Fds::default();
        let fd = ram.open(&mut sender, "/etc/motd", READ_ONLY).unwrap();
        assert_eq!(ram.read(&mut sender, fd, &mut [0; 3]), Ok(3));
        let label = ram.export_pass(&mut passes, &sender, fd).unwrap();
        let mut receiver = Fds::default();
        let held = ram.adopt_pass(&mut passes, &mut receiver, label).unwrap();
        let mut rest = [0; 3];
        assert_eq!(ram.read(&mut receiver, held.fd, &mut rest), Ok(3));
        assert_eq!(&rest, b"fet");
        let mut again = [0; 1];
        assert_eq!(ram.read(&mut sender, fd, &mut again), Ok(1));
        assert_eq!(&again, b"o");
    }

    #[test]
    fn an_unspent_pass_gives_the_reference_back_and_the_last_one_closes() {
        let mut ram = Ram::default();
        let mut passes = Passes::new();
        let mut sender = Fds::default();
        let fd = ram.open(&mut sender, "/etc/motd", READ_ONLY).unwrap();
        let token = ram.description_token(&sender, fd).unwrap();
        let label = ram.export_pass(&mut passes, &sender, fd).unwrap();
        // With the sender still holding it, giving the pass up leaves the description.
        assert!(ram.drop_pass(&mut passes, label));
        assert_eq!(counts(&ram, token), (1, 1));
        assert!(!ram.drop_pass(&mut passes, label));
        // The sender closes while the pass is in flight, then the pass goes unspent: the last
        // reference closes the description and returns its charge.
        let label = ram.export_pass(&mut passes, &sender, fd).unwrap();
        let root = sender.root;
        ram.close(&mut sender, fd).unwrap();
        assert_eq!(ram.open_descriptions(), 1);
        assert_eq!(ram.storage.usage(root).descriptions, 1);
        assert!(ram.drop_pass(&mut passes, label));
        assert_eq!(ram.open_descriptions(), 0);
        assert_eq!(ram.storage.usage(root).descriptions, 0);
        assert_eq!(passes.count(), 0);
    }

    #[test]
    fn the_last_reference_through_a_pass_ends_the_lock_custody_of_the_description() {
        let mut ram = Ram::default();
        let mut passes = Passes::new();
        let mut sender = Fds::default();
        let fd = ram.open(&mut sender, "/etc/motd", READ_ONLY).unwrap();
        let token = ram.description_token(&sender, fd).unwrap();
        let label = ram.export_pass(&mut passes, &sender, fd).unwrap();
        ram.close(&mut sender, fd).unwrap();
        // While the pass is in flight the description is live (its locks stay held).
        let (_, lifetimes) = ram.lock_parts();
        assert!(lifetimes.live(token));
        assert!(ram.drop_pass(&mut passes, label));
        // The pass was the last reference: the description is gone with its locks' owner, and the
        // place is free for a new description whose generation differs.
        let (_, lifetimes) = ram.lock_parts();
        assert!(!lifetimes.live(token));
        let mut other = Fds::default();
        let again = ram.open(&mut other, "/etc/motd", READ_ONLY).unwrap();
        let fresh = ram.description_token(&other, again).unwrap();
        assert_ne!(fresh, token);
    }

    #[test]
    fn the_limits_hold_for_the_service_and_for_a_tree() {
        let mut ram = Ram::default();
        let mut passes = Passes::new();
        let mut sender = Fds::default();
        let fd = ram.open(&mut sender, "/etc/motd", READ_ONLY).unwrap();
        let mut labels = [0; PASSES_PER_ROOT];
        for label in &mut labels {
            *label = ram.export_pass(&mut passes, &sender, fd).unwrap();
        }
        // The ninth of one tree is refused, and nothing changed.
        let token = ram.description_token(&sender, fd).unwrap();
        let before = counts(&ram, token);
        assert_eq!(
            ram.export_pass(&mut passes, &sender, fd),
            Err(TOO_MANY_OPEN_FILES)
        );
        assert_eq!(counts(&ram, token), before);
        // Another tree has its own share, up to the service's most.
        let mut others = Fds {
            root: Root {
                id: 7,
                generation: 1,
            },
            ..Fds::default()
        };
        let other_fd = ram.open(&mut others, "/etc/motd", READ_ONLY).unwrap();
        let mut made = PASSES_PER_ROOT;
        while made < PASSES_MAX {
            let mut tree = Fds {
                root: Root {
                    id: 100 + made as u64,
                    generation: 1,
                },
                ..Fds::default()
            };
            let f = ram.open(&mut tree, "/etc/motd", READ_ONLY).unwrap();
            ram.export_pass(&mut passes, &tree, f).unwrap();
            made += 1;
        }
        assert_eq!(passes.count(), PASSES_MAX);
        assert_eq!(
            ram.export_pass(&mut passes, &others, other_fd),
            Err(TOO_MANY_OPEN_FILES)
        );
        // A spent or given-up pass makes room again.
        assert!(ram.drop_pass(&mut passes, labels[3]));
        assert!(ram.export_pass(&mut passes, &sender, fd).is_ok());
    }

    #[test]
    fn an_adoption_refused_for_want_of_a_place_leaves_the_pass_unspent() {
        let mut ram = Ram::default();
        let mut passes = Passes::new();
        let mut sender = Fds::default();
        let fd = ram.open(&mut sender, "/etc/motd", READ_ONLY).unwrap();
        let mut receiver = Fds::default();
        // Fill the places of the receiver (every one a description of its own).
        let mut held = 0;
        while ram.open(&mut receiver, "/etc/motd", READ_ONLY).is_ok() {
            held += 1;
            if held >= crate::numbers::PLACES {
                break;
            }
        }
        let label = ram.export_pass(&mut passes, &sender, fd).unwrap();
        assert_eq!(
            ram.adopt_pass(&mut passes, &mut receiver, label),
            Err(TOO_MANY_OPEN_FILES)
        );
        // The pass is unspent: the table still has it, and it adopts after a place frees.
        assert_eq!(passes.count(), 1);
        ram.close(&mut receiver, 3).unwrap();
        let adopted = ram.adopt_pass(&mut passes, &mut receiver, label).unwrap();
        assert_eq!(adopted.fd, 3);
    }

    #[test]
    fn the_adopting_session_gets_the_description_and_the_sender_session_none_of_the_receiver_s() {
        // ADOPT puts the description into the session that sends it (the receiver's), never
        // into the exporter's: the exporter's table is the same after an adoption.
        let mut ram = Ram::default();
        let mut passes = Passes::new();
        let mut sender = Fds::default();
        let fd = ram.open(&mut sender, "/etc/motd", READ_ONLY).unwrap();
        let numbers_before: Vec<u32> = ram.numbers(&sender).collect();
        let label = ram.export_pass(&mut passes, &sender, fd).unwrap();
        let mut receiver = Fds::default();
        let held = ram.adopt_pass(&mut passes, &mut receiver, label).unwrap();
        let numbers_after: Vec<u32> = ram.numbers(&sender).collect();
        assert_eq!(numbers_before, numbers_after);
        assert_eq!(ram.numbers(&receiver).collect::<Vec<_>>(), [held.fd]);
    }

    #[test]
    fn flock_and_ofd_locks_stay_while_a_pass_is_in_flight_and_go_with_its_last_reference() {
        use crate::locks::{
            Kind, Owner, Range,
            simple::{Command, Request, SimpleLocks, SweepCursor},
        };
        extern crate std;
        let mut table = std::boxed::Box::<SimpleLocks>::new_uninit();
        // SAFETY: the box owns aligned uninitialized storage that `initialize_at` fills.
        let mut table = unsafe {
            SimpleLocks::initialize_at(table.as_mut_ptr());
            table.assume_init()
        };
        let mut ram = Ram::default();
        let mut passes = Passes::new();
        let mut sender = Fds::default();
        let fd = ram.open(&mut sender, "/etc/motd", READ_ONLY).unwrap();
        let token = ram.description_token(&sender, fd).unwrap();
        let held = TentativeOpen {
            fd,
            description: token,
        };
        let file = ram.live_description(&sender, held).unwrap().0;
        let flock = Owner::Flock {
            slot: token.slot,
            generation: token.generation,
        };
        let ofd = Owner::Description {
            slot: token.slot,
            generation: token.generation,
        };
        for owner in [flock, ofd] {
            let request = Request {
                inode: file,
                owner,
                root: 0,
                range: Range::relative(0, 0, 0).unwrap(),
                command: Command::Set(Some(Kind::Read)),
            };
            table
                .set(&mut ram.storage, sender.root, request, |_| true)
                .unwrap();
        }
        let label = ram.export_pass(&mut passes, &sender, fd).unwrap();
        ram.close(&mut sender, fd).unwrap();
        let sweep = |ram: &mut Ram<'_>, table: &mut SimpleLocks| {
            let mut cursor = SweepCursor::default();
            cursor.restart();
            let (storage, lifetimes) = ram.lock_parts();
            while cursor.pending() {
                table.sweep_run(storage, &mut cursor, 64, |owner| match owner {
                    Owner::Process(_) => true,
                    Owner::Flock { slot, generation } | Owner::Description { slot, generation } => {
                        lifetimes.live(Token { slot, generation })
                    }
                });
            }
        };
        // In flight, the pass holds the description: both locks survive a sweep.
        sweep(&mut ram, &mut table);
        assert!(table.holds(flock) && table.holds(ofd));
        // Unspent, the last reference goes: the next sweep removes both.
        assert!(ram.drop_pass(&mut passes, label));
        sweep(&mut ram, &mut table);
        assert!(!table.holds(flock) && !table.holds(ofd));
    }
}
