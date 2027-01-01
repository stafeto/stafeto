// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The places of the loaders (spec 2, 3.2; 5c): LOADERS of them, one for
//! each child whose loader runs, from SpawnStart until the loader takes
//! its program's sessions (Take), its process ends, or the parent aborts.
//! A place keeps what the service holds for the loader (`T`), the stage
//! of the load and the IDs a file service said the file sets (SetId).
//! Each place has a generation, which moves whenever the place is taken,
//! so its ticket (Vouch gives it, SetId names it) names one attempt and
//! never a later one. The service answers Vouch of a loader's identity
//! with the ticket only while the place loads (condition O5), takes SetId only then
//! and only once (condition O4), and applies it only to the record whose place it
//! is, at SpawnCommit; Abort, the end of the process and Take wipe it with
//! the place.

use crate::records::Mark;
use proto_process::{Credentials, NO_ID, RECORDS, SPAWN_RESETIDS};

/// The service's own pages it keeps out of the pool of the children's
/// quotas (5c): the objects of the pages of its records (8 of 32 pages),
/// the data and stacks of its loaders (16 of 6 pages) and room for the
/// tables of its mappings.
pub const RESERVE: u64 = 384 * 4096 + DEBUG;
#[cfg(feature = "debug")]
const DEBUG: u64 = crate::debug::RESERVE;
#[cfg(not(feature = "debug"))]
const DEBUG: u64 = 0;

/// Whether a child of `quota` bytes fits the pool: the service's quota
/// left (`free`) keeps RESERVE after it.
pub const fn pool_allows(free: u64, quota: u64) -> bool {
    match free.checked_sub(RESERVE) {
        Some(pool) => quota <= pool,
        None => false,
    }
}

/// The quota of the process of a child of fork whose parent's process has
/// `nominal` bytes of quota and pays for `image_pages` pages of code and
/// read-only data that the child shares (spec 2, 3.12.2): the child pays
/// for none of those, so it needs what is left, and at least a quarter of
/// the quota for what the parent's data, heap and stacks grow to. A parent
/// that did not pay for its image (it joined an object another process
/// made) has `image_pages` 0 and the child gets the whole.
pub const fn fork_quota(nominal: u64, image_pages: u32) -> u64 {
    const PAGE: u64 = 4096;
    let floor = (nominal / 4).next_multiple_of(PAGE);
    let need = nominal.saturating_sub(image_pages as u64 * PAGE);
    let quota = if need > floor { need } else { floor };
    if quota > nominal { nominal } else { quota }
}

/// The mark a record gets when its load commits (SpawnCommit, ExecCommit):
/// the loader opened the file of grant `grant` (None for no grant) and the
/// record descends from the init record the grant is `under` (`in_scope`).
/// Depth 0: the program itself, which never holds a place (its quota is
/// that of the record, K4).
pub fn load_mark(grant: Option<u8>, in_scope: bool) -> Option<Mark> {
    grant.filter(|_| in_scope).map(|grant| Mark {
        grant,
        depth: 0,
        holds: false,
    })
}

/// The mark of the child of fork of a process marked `parent`: one
/// generation deeper, and it holds a place of the grant when the depth is
/// within the grant's and fewer places than it has are held. `held` counts
/// the places of a grant and runs only for a marked parent, since it walks
/// the table of records. The effective user ID, the name of the record and
/// `argv[0]` play no part.
pub fn fork_mark(
    parent: Option<Mark>,
    grants: &proto_init::Grants,
    held: impl FnOnce(u8) -> u32,
) -> Option<Mark> {
    let parent = parent?;
    let line = grants.lines().get(usize::from(parent.grant))?;
    let depth = parent.depth.saturating_add(1);
    let holds = depth <= line.depth && held(parent.grant) < u32::from(line.places);
    Some(Mark {
        grant: parent.grant,
        depth,
        holds,
    })
}

/// The quotas of a command that a user other than 0 leaves in the pool past RESERVE (#719):
/// what a fork and the exec of its child hold at once, so a process of user 0 that exists
/// already, such as the console's shell, starts a program and a set-ID start goes through.
/// Root cannot log in over SSH in the images that ship (Dropbear runs with `-w`): the owner logs
/// in as `user` and reaches root with `doas`, and such a login takes its processes from the part
/// that users share, so the reserve does not help it (stafeto#1840). More takes sessions from
/// the users: with 4 the image with the network gave a user 5 sessions with a terminal of the 7
/// that `net-ssh` asks for.
pub const USER_RESERVE_QUOTAS: u64 = 2;

/// The bytes of the pool a start by real user ID `uid` leaves for user 0, when the record of
/// the caller has `quota` bytes: the programs below one launcher have its quota.
pub const fn user_reserve(uid: u32, quota: u64) -> u64 {
    // Deliberate breakage (`cargo xtask posix-procs user-pool-break`): no reserve, so one
    // user empties the pool.
    if uid == 0 || cfg!(feature = "break-user-pool") {
        0
    } else {
        quota.saturating_mul(USER_RESERVE_QUOTAS)
    }
}

/// Whether the pool admits a child of `quota` bytes: the service's free
/// quota `free` less the reserve of the free places of the grants (a child
/// that `holder`s a place takes them) keeps RESERVE after the child.
pub fn pool_admits(
    free: u64,
    grants: &proto_init::Grants,
    held: impl Fn(u8) -> u32,
    holder: bool,
    user: u64,
    quota: u64,
) -> bool {
    // A child that holds a place takes pages set apart for it.
    let reserve = if holder {
        0
    } else if grants.len == 0 {
        user
    } else {
        pool_reserve(grants, held).saturating_add(user)
    };
    pool_allows(free.saturating_sub(reserve), quota)
}

/// Whether the pool, less its own RESERVE, holds the places of all the
/// grants: the service refuses lines that do not fit, since every other
/// child would find the pool empty.
pub fn grants_fit(free: u64, grants: &proto_init::Grants) -> bool {
    free.checked_sub(RESERVE)
        .is_some_and(|pool| grants.pages_total() * 4096 <= pool)
}

/// The bytes of the pool set apart for the places of the grants that are
/// free: another child cannot take them (a child that holds a place takes
/// them). `held` counts the places held of a grant.
pub fn pool_reserve(grants: &proto_init::Grants, held: impl Fn(u8) -> u32) -> u64 {
    grants
        .lines()
        .iter()
        .enumerate()
        .map(|(n, g)| {
            let free = u32::from(g.places).saturating_sub(held(n as u8));
            u64::from(free) * u64::from(g.pages) * 4096
        })
        .sum()
}

/// The credentials a child of `parent` starts with: those of an exec, the
/// saved IDs taken from the effective ones, and the effective ones reset
/// to the real ones for POSIX_SPAWN_RESETIDS ([P24-SPAWN], [P24-EXEC]).
pub fn child_credentials(parent: Credentials, flags: u32) -> Credentials {
    let (euid, egid) = if flags & SPAWN_RESETIDS != 0 {
        (parent.uid, parent.gid)
    } else {
        (parent.euid, parent.egid)
    };
    Credentials {
        euid,
        suid: euid,
        egid,
        sgid: egid,
        ..parent
    }
}

/// `c` with the IDs of a set-ID file (SetId, NO_ID for one the file does
/// not set): the effective and the saved ID take it, the real one stays.
pub fn set_ids(c: Credentials, (uid, gid): (u32, u32)) -> Credentials {
    let (euid, egid) = (
        if uid == NO_ID { c.euid } else { uid },
        if gid == NO_ID { c.egid } else { gid },
    );
    Credentials {
        euid,
        suid: euid,
        egid,
        sgid: egid,
        ..c
    }
}

/// The bytes of the code of the loader one portion of the load maps: eight
/// pages of 4096 bytes. A mapping of executable pages costs about a thousand
/// ticks a page under -icount, and the whole code of the loader (20 pages)
/// in one portion passed 0.9 of term B.
pub const CODE_CHUNK_BYTES: u64 = 8 * 4096;

/// The offset and the length of piece `chunk` of `code_len` bytes of code, or
/// none past the last.
pub fn code_chunk(code_len: u64, chunk: u64) -> Option<(u64, u64)> {
    let offset = chunk.checked_mul(CODE_CHUNK_BYTES)?;
    if offset >= code_len {
        return None;
    }
    Some((offset, (code_len - offset).min(CODE_CHUNK_BYTES)))
}

/// The level of the place of the notices of the portions of a load: the
/// level of the one who asked, so that the kernel puts a portion among the
/// requests by that level (spec 2, 3.1), but never above the service's own.
pub const fn portion_level(requester: u8, service: u8) -> u8 {
    if requester < 1 {
        1
    } else if requester > service {
        service
    } else {
        requester
    }
}

/// The loaders that run at most: the service pays for their data and
/// stack (six pages each) and holds a place of its channel for each.
pub const LOADERS: usize = 16;
/// The loaders of one parent at once (5c, decision 7): a process that
/// starts spawns and never finishes them holds no more places than these.
/// A place the parent committed (Ready) is out of the count: the parent
/// finished that load, and only the child's loader holds the place until
/// its Take. The pool of LOADERS bounds those places, and a parent whose
/// children's loaders lag may hold many of them for a short time.
pub const LOADERS_OF_PARENT: usize = 2;

/// The places of the loaders that users other than 0 leave free (#719): a process holds
/// LOADERS_OF_PARENT of them, so eight processes of one user held all, with no end in time.
pub const LOADER_RESERVE: usize = 4;
/// The places of the loaders one real user ID other than 0 holds at most (#719): half of those
/// past LOADER_RESERVE, so that one such user leaves places for another. A burst of a shell
/// takes more than these, and the POSIX layer asks a refused start again for a second.
pub const LOADERS_OF_USER: usize = 6;

/// Where a load is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// The record and its process exist, and the portions of the loop put
    /// the loader into the process (page, code, data, thread); no loader
    /// runs yet, and nothing of the place answers Boot.
    Making,
    /// The loader's thread was started; it has not said Boot.
    Booting,
    /// Boot came: the parent has the loader's start channel, and the
    /// loader opens and reads the program.
    Loading,
    /// The loader said the image is ready (Ready): the parent may commit.
    Loaded,
    /// SpawnCommit or ExecCommit came: the record lives, and the loader
    /// takes its program's sessions next.
    Ready,
}

/// A place of a loader.
pub struct Place<T> {
    /// The record of the child it loads, and that of the parent.
    pub record: usize,
    pub parent: usize,
    /// The image of the record it loads.
    pub image: u32,
    pub stage: Stage,
    /// The user and group IDs the file sets (NO_ID for none), once a file
    /// service said so for this place.
    pub set_id: Option<(u32, u32)>,
    #[cfg(feature = "image-probe")]
    pub image_probe_counts: crate::image_probe::Counts,
    /// The pages of the code and the read-only data the loader mapped, as
    /// it said in Ready: the record's `image_pages` once it commits.
    pub image_pages: u32,
    /// The grant of quota the file the loader opened for the code belongs
    /// to, as its number plus one (0 for none).
    pub grant: u8,
    /// What the service holds for the loader.
    pub held: T,
}

/// Why SetId is refused: no place of the ticket, a place of another
/// record or image, one that does not load now, or one that has a SetId.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused;

pub struct Loaders<T> {
    places: [Option<Place<T>>; LOADERS],
    generations: [u32; LOADERS],
    /// The place of each record whose loader runs.
    of_record: [Option<u8>; RECORDS],
}

impl<T> Default for Loaders<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Loaders<T> {
    /// What `new` makes, in place in zeroed memory (the service's `.bss`).
    ///
    /// # Safety
    /// `at` is valid for writes, exclusive and zeroed.
    #[cfg(target_os = "none")]
    pub unsafe fn initialize_at(at: *mut Self) {
        // SAFETY: the field is in bounds and written once; the others are
        // zero in `new`.
        unsafe { rt::bss::fill_none(core::ptr::addr_of_mut!((*at).places)) };
    }

    pub const fn new() -> Self {
        Self {
            places: [const { None }; LOADERS],
            generations: [0; LOADERS],
            of_record: [None; RECORDS],
        }
    }

    /// Whether a place is free.
    pub fn room(&self) -> bool {
        self.places
            .iter()
            .zip(&self.generations)
            .any(|(place, &generation)| place.is_none() && generation != u32::MAX)
    }

    /// Whether a load of a process of real user ID `uid` may take a place: any free one for
    /// user 0, else one of those past LOADER_RESERVE while the user holds fewer than
    /// LOADERS_OF_USER. `uid_of` gives the real user ID of the record a place loads. One walk
    /// of the LOADERS places.
    pub fn user_room(&self, uid: u32, uid_of: impl Fn(usize) -> Option<u32>) -> bool {
        if uid == 0 {
            return true;
        }
        let (mut free, mut own) = (0, 0);
        for (place, &generation) in self.places.iter().zip(&self.generations) {
            match place {
                Some(place) if uid_of(place.record) == Some(uid) => own += 1,
                None if generation != u32::MAX => free += 1,
                _ => {}
            }
        }
        // Deliberate breakages (`cargo xtask posix-procs user-loaders-break`: no places are
        // left free of users; `user-loaders-each-break`: one user takes all of them).
        (cfg!(feature = "break-user-loaders") || free > LOADER_RESERVE)
            && (cfg!(feature = "break-user-loaders-each") || own < LOADERS_OF_USER)
    }

    /// Whether the record in `parent` may start another load: a place is
    /// free and it has fewer than LOADERS_OF_PARENT places not yet
    /// committed.
    pub fn room_for(&self, parent: usize) -> bool {
        let own = self
            .places
            .iter()
            .flatten()
            .filter(|p| p.parent == parent && p.stage != Stage::Ready)
            .count();
        self.room() && own < LOADERS_OF_PARENT
    }

    /// Whether the place of `record` is committed and its loader has not
    /// taken: a stop of the record waits for the Take, so that a stopped
    /// record does not hold its place (and the pool of places) for as long
    /// as the stop lasts.
    pub fn waits_for_take(&self, record: usize) -> bool {
        self.of(record)
            .and_then(|slot| self.get(slot))
            .is_some_and(|p| p.stage == Stage::Ready)
    }

    /// A place for the loader of the record in `record`, a child of the
    /// record in `parent`, image `image`: Booting, one generation on. None
    /// with every place taken, when the parent has LOADERS_OF_PARENT, or
    /// when the record has one.
    pub fn take(&mut self, record: usize, parent: usize, image: u32, held: T) -> Option<usize> {
        if self.of_record[record].is_some() || !self.room_for(parent) {
            return None;
        }
        let index = self
            .places
            .iter()
            .zip(&self.generations)
            .position(|(place, &generation)| place.is_none() && generation != u32::MAX)?;
        self.generations[index] += 1;
        self.places[index] = Some(Place {
            record,
            parent,
            image,
            stage: Stage::Booting,
            set_id: None,
            #[cfg(feature = "image-probe")]
            image_probe_counts: crate::image_probe::Counts::default(),
            image_pages: 0,
            grant: 0,
            held,
        });
        self.of_record[record] = Some(index as u8);
        Some(index)
    }

    /// The place a notice of a portion names by its `ticket` (the ticket of
    /// the place when it made the notice's place of the channel), while the
    /// place holds that very load: a notice of a place that went, or of an
    /// earlier load in the same place, finds another generation and names
    /// none.
    pub fn portion_slot(&self, ticket: u64) -> Option<usize> {
        let slot = (ticket & 0xFF) as usize;
        (slot < LOADERS && self.places[slot].is_some() && self.ticket(slot) == ticket)
            .then_some(slot)
    }

    /// The place of the loader of the record in `record`.
    pub fn of(&self, record: usize) -> Option<usize> {
        self.of_record
            .get(record)
            .copied()
            .flatten()
            .map(usize::from)
    }

    pub fn get(&self, index: usize) -> Option<&Place<T>> {
        self.places.get(index)?.as_ref()
    }

    pub fn get_mut(&mut self, index: usize) -> Option<&mut Place<T>> {
        self.places.get_mut(index)?.as_mut()
    }

    /// The ticket of the place in `index`: its generation and its index.
    pub fn ticket(&self, index: usize) -> u64 {
        u64::from(self.generations[index]) << 8 | index as u64
    }

    /// The ticket of the loader of the record in `record`, while it loads:
    /// what Vouch says of its identity. None before Boot and from
    /// SpawnCommit on, so a copy of the identity proves nothing then.
    pub fn vouches(&self, record: usize) -> Option<u64> {
        let index = self.of(record)?;
        let place = self.get(index)?;
        (place.stage == Stage::Loading).then(|| self.ticket(index))
    }

    /// A paid retention query distinguishes live loading authority from handoff.
    pub fn retained(
        &self,
        record: usize,
        image: u32,
        ticket: u64,
        accepted_image: u32,
        accepted_ticket: u64,
        alive: bool,
    ) -> Option<proto_process::RetainedLoaderState> {
        use proto_process::RetainedLoaderState::{Handoff, Loading};
        if alive && image == accepted_image && ticket != 0 && ticket == accepted_ticket {
            return Some(Handoff);
        }
        let slot = self.of(record)?;
        let place = self.get(slot)?;
        if place.image != image || self.ticket(slot) != ticket {
            return None;
        }
        match place.stage {
            Stage::Loading => Some(Loading),
            Stage::Loaded => Some(Handoff),
            Stage::Making | Stage::Booting | Stage::Ready => None,
        }
    }

    /// SetId of a file service for the place of `ticket`: kept when the
    /// place loads the record in `record`, image `image`, and has none.
    pub fn set_id(
        &mut self,
        ticket: u64,
        record: usize,
        image: u32,
        ids: (u32, u32),
    ) -> Result<(), Refused> {
        let index = (ticket & 0xFF) as usize;
        if index >= LOADERS || self.ticket(index) != ticket {
            return Err(Refused);
        }
        let place = self.places[index].as_mut().ok_or(Refused)?;
        if place.record != record
            || place.image != image
            || place.stage != Stage::Loading
            || place.set_id.is_some()
        {
            return Err(Refused);
        }
        place.set_id = Some(ids);
        Ok(())
    }

    /// Ready of the loader of the record in `record`: its image is loaded,
    /// and the place may be committed.
    pub fn loaded(&mut self, record: usize) -> Result<(), Refused> {
        let index = self.of(record).ok_or(Refused)?;
        let place = self.places[index].as_mut().ok_or(Refused)?;
        if place.stage != Stage::Loading {
            return Err(Refused);
        }
        place.stage = Stage::Loaded;
        Ok(())
    }

    /// SpawnCommit or ExecCommit of the record in `record`, whose loader
    /// said its image is ready: the place is Ready, and what SetId kept
    /// comes back to be applied. A commit before Ready is refused, so no
    /// place waits for a load its parent never lets finish.
    pub fn commit(&mut self, record: usize) -> Result<Option<(u32, u32)>, Refused> {
        let index = self.of(record).ok_or(Refused)?;
        let place = self.places[index].as_mut().ok_or(Refused)?;
        if place.stage != Stage::Loaded {
            return Err(Refused);
        }
        place.stage = Stage::Ready;
        Ok(place.set_id.take())
    }

    /// The place of the record in `record` goes, with its SetId; the next
    /// attempt in it has another ticket.
    pub fn free(&mut self, record: usize) -> Option<Place<T>> {
        let index = self.of(record)?;
        self.of_record[record] = None;
        self.generations[index] = self.generations[index].saturating_add(1);
        self.places[index].take()
    }

    /// The records whose loads the record in `parent` started and has not
    /// committed, itself aside: what an exec of `parent` stops.
    pub fn uncommitted_of(&self, parent: usize) -> impl Iterator<Item = usize> + '_ {
        self.places
            .iter()
            .flatten()
            .filter(move |p| p.parent == parent && p.record != parent && p.stage != Stage::Ready)
            .map(|p| p.record)
    }

    /// The places taken.
    pub fn count(&self) -> usize {
        self.places.iter().flatten().count()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn code_pieces_cover_the_code_once() {
        for pages in [1u64, 7, 8, 9, 20, 24] {
            let code_len = pages * 4096;
            let mut at = 0;
            let mut chunk = 0;
            while let Some((offset, len)) = code_chunk(code_len, chunk) {
                assert_eq!(offset, at);
                assert!(len > 0 && len <= CODE_CHUNK_BYTES);
                at += len;
                chunk += 1;
            }
            assert_eq!(at, code_len);
            assert_eq!(chunk, pages.div_ceil(8));
        }
        assert_eq!(code_chunk(0, 0), None);
    }

    use super::*;

    fn grants() -> proto_init::Grants {
        proto_init::Grants::parse(
            b"grant a program=/bin/a under=u memory=256M places=2 depth=2\n\
              grant b program=/bin/b under=u memory=64M places=1 depth=1\n",
        )
        .unwrap()
    }

    #[test]
    fn the_mark_comes_from_the_file_and_the_scope_alone() {
        assert_eq!(load_mark(None, true), None);
        assert_eq!(load_mark(Some(1), false), None, "another init record");
        let mark = load_mark(Some(1), true).unwrap();
        assert_eq!((mark.grant, mark.depth, mark.holds), (1, 0, false));
    }

    #[test]
    fn a_child_of_fork_holds_a_place_by_depth_and_free_places() {
        let g = grants();
        let marked = |depth, holds| {
            Some(Mark {
                grant: 0,
                depth,
                holds,
            })
        };
        // No mark, no walk of the table.
        assert_eq!(fork_mark(None, &g, |_| panic!("walked")), None);
        let first = fork_mark(marked(0, false), &g, |_| 0).unwrap();
        assert_eq!((first.depth, first.holds), (1, true));
        let second = fork_mark(marked(1, true), &g, |_| 1).unwrap();
        assert_eq!((second.depth, second.holds), (2, true), "depth 2 of 2");
        let third = fork_mark(marked(2, true), &g, |_| 0).unwrap();
        assert_eq!((third.depth, third.holds), (3, false), "past the depth");
        let full = fork_mark(marked(0, false), &g, |_| 2).unwrap();
        assert!(!full.holds && full.depth == 1, "the places are held");
        // Grant b has one place and depth 1.
        let b = Some(Mark {
            grant: 1,
            depth: 1,
            holds: true,
        });
        assert!(!fork_mark(b, &g, |_| 0).unwrap().holds, "depth 2 of 1");
        assert_eq!(
            fork_mark(
                Some(Mark {
                    grant: 9,
                    depth: 0,
                    holds: false
                }),
                &g,
                |_| 0
            ),
            None
        );
    }

    #[test]
    fn exec_and_the_other_children_leave_the_free_places_to_the_holders() {
        let g = grants();
        let page = 4096u64;
        let all = (2 * 65_536 + 16_384) * page;
        let free = RESERVE + 100 * page + all;
        let none = |_| 0;
        // fork, posix_spawn and exec of a process that holds nothing:
        assert!(pool_admits(free, &g, none, false, 0, 100 * page));
        assert!(!pool_admits(free, &g, none, false, 0, 101 * page));
        // a child that holds a place takes from the reserve:
        assert!(pool_admits(free, &g, none, true, 0, 65_536 * page));
        // no grants, no reserve:
        let no = proto_init::Grants::NONE;
        assert!(pool_admits(
            RESERVE + 101 * page,
            &no,
            none,
            false,
            0,
            101 * page
        ));
        // the grants fit a pool that holds their places and RESERVE:
        assert!(grants_fit(RESERVE + all, &g));
        assert!(!grants_fit(RESERVE + all - 1, &g));
        assert!(!grants_fit(10, &g));
    }

    #[test]
    fn the_pool_keeps_room_for_user_0() {
        let no = proto_init::Grants::NONE;
        let page = 4096u64;
        let quota = 1024 * page;
        let none = |_| 0;
        assert_eq!(user_reserve(0, quota), 0);
        let keep = user_reserve(1000, quota);
        assert_eq!(keep, 2 * quota);
        // A user starts a child while two quotas stay after it; user 0 takes them.
        let free = RESERVE + keep + quota;
        assert!(pool_admits(free, &no, none, false, keep, quota));
        assert!(!pool_admits(free - page, &no, none, false, keep, quota));
        assert!(pool_admits(free - page, &no, none, false, 0, quota));
        // The reserve of the grants stands beside it, and a child that holds a place takes
        // the pages set apart for it.
        let g = grants();
        let all = (2 * 65_536 + 16_384) * page;
        assert!(pool_admits(free + all, &g, none, false, keep, quota));
        assert!(!pool_admits(
            free + all - page,
            &g,
            none,
            false,
            keep,
            quota
        ));
        assert!(pool_admits(RESERVE + quota, &g, none, true, keep, quota));
    }

    #[test]
    fn the_free_places_are_set_apart_in_the_pool() {
        let g = grants();
        let page = 4096u64;
        let all = (2 * 65_536 + 16_384) * page;
        assert_eq!(pool_reserve(&g, |_| 0), all);
        assert_eq!(pool_reserve(&g, |n| u32::from(n == 0)), all - 65_536 * page);
        assert_eq!(pool_reserve(&g, |_| 5), 0, "never below zero");
        // An ordinary child sees the pool less the reserve.
        let free = RESERVE + 100 * page + all;
        assert!(!pool_allows(free - pool_reserve(&g, |_| 0), 101 * page));
        assert!(pool_allows(free - pool_reserve(&g, |_| 0), 100 * page));
        // A child that holds a place takes from the reserve.
        assert!(pool_allows(free, 65_536 * page));
    }

    #[test]
    fn a_forked_child_pays_for_what_it_does_not_share() {
        const PAGE: u64 = 4096;
        assert_eq!(fork_quota(1160 * PAGE, 0), 1160 * PAGE);
        assert_eq!(fork_quota(1160 * PAGE, 650), 510 * PAGE);
        assert_eq!(
            fork_quota(1160 * PAGE, 1000),
            290 * PAGE,
            "a quarter at least"
        );
        assert_eq!(fork_quota(1160 * PAGE, 5000), 290 * PAGE);
        assert_eq!(fork_quota(3 * PAGE, 1), 2 * PAGE);
        assert_eq!(fork_quota(PAGE, 0), PAGE, "never above the record's");
    }

    #[test]
    fn retained_loader_distinguishes_loading_handoff_and_retired_attempts() {
        use proto_process::RetainedLoaderState::{Handoff, Loading};
        let mut t = Loaders::<()>::new();
        let ticket = loading(&mut t, 5);
        assert_eq!(t.retained(5, 1, ticket, 1, 0, false), Some(Loading));
        t.loaded(5).unwrap();
        assert_eq!(t.retained(5, 1, ticket, 1, 0, false), Some(Handoff));
        t.commit(5).unwrap();
        assert_eq!(t.retained(5, 1, ticket, 1, 0, true), None);
        assert_eq!(t.retained(5, 1, ticket, 1, ticket, true), Some(Handoff));
        t.free(5).unwrap();
        assert_eq!(t.retained(5, 1, ticket, 1, ticket, true), Some(Handoff));
        assert_eq!(t.retained(5, 1, ticket, 1, ticket, false), None);
        let slot = t.take(5, 5, 2, ()).unwrap();
        let next = t.ticket(slot);
        t.get_mut(slot).unwrap().stage = Stage::Loading;
        assert_eq!(t.retained(5, 1, ticket, 1, ticket, true), Some(Handoff));
        t.loaded(5).unwrap();
        assert_eq!(t.retained(5, 2, next, 1, ticket, true), Some(Handoff));
        t.free(5).unwrap();
        assert_eq!(t.retained(5, 2, next, 1, ticket, true), None);
        assert_eq!(t.retained(5, 1, ticket, 1, ticket, true), Some(Handoff));
        assert_eq!(t.retained(5, 1, ticket, 2, next, true), None);
    }

    #[test]
    fn an_exhausted_ticket_place_is_retired_permanently() {
        let mut t = Loaders::<()>::new();
        t.generations.fill(u32::MAX);
        assert!(!t.room());
        assert_eq!(t.take(5, 0, 1, ()), None);
        t.generations[3] = u32::MAX - 1;
        assert!(t.room());
        assert_eq!(t.take(5, 0, 1, ()), Some(3));
        let last = t.ticket(3);
        assert_eq!(last, (u64::from(u32::MAX) << 8) | 3);
        assert!(t.free(5).is_some());
        assert_eq!(t.generations[3], u32::MAX);
        assert!(!t.room());
        assert_eq!(t.take(5, 0, 2, ()), None);
        t.generations[4] = 0;
        assert_eq!(t.take(5, 0, 2, ()), Some(4));
        assert_ne!(t.ticket(4), last);
    }

    /// RESETIDS takes the real IDs for the effective ones; the saved ones
    /// follow the effective ones, as at an exec; a set-ID file's IDs win
    /// over both, and the real ones stay.
    #[test]
    fn credentials_of_a_child() {
        let parent = Credentials {
            uid: 1,
            euid: 2,
            suid: 3,
            gid: 4,
            egid: 5,
            sgid: 6,
        };
        let plain = child_credentials(parent, 0);
        assert_eq!(plain.words(), [1, 2, 2, 4, 5, 5]);
        let reset = child_credentials(parent, SPAWN_RESETIDS);
        assert_eq!(reset.words(), [1, 1, 1, 4, 4, 4]);
        assert_eq!(set_ids(reset, (0, NO_ID)).words(), [1, 0, 0, 4, 4, 4]);
        assert_eq!(set_ids(reset, (NO_ID, 7)).words(), [1, 1, 1, 4, 7, 7]);
    }

    /// The notices of the portions of a load stand at the level of the one
    /// who asked, never above the service's level and never at 0.
    #[test]
    fn a_portion_stands_at_the_level_of_the_one_who_asked() {
        assert_eq!(portion_level(10, 52), 10);
        assert_eq!(portion_level(52, 52), 52);
        assert_eq!(portion_level(63, 52), 52);
        assert_eq!(portion_level(0, 52), 1);
    }

    /// A notice of a place that went, or of an earlier load in the place,
    /// does nothing: its ticket is another.
    #[test]
    fn a_notice_of_an_earlier_load_names_no_place() {
        let mut t = Loaders::<()>::new();
        let first = t.take(5, 0, 1, ()).unwrap();
        let old = t.ticket(first);
        assert_eq!(t.portion_slot(old), Some(first));
        t.free(5).unwrap();
        assert_eq!(t.portion_slot(old), None, "the place went");
        let again = t.take(6, 0, 1, ()).unwrap();
        assert_eq!(again, first, "the same place");
        assert_eq!(t.portion_slot(old), None, "another load in it");
        assert_eq!(t.portion_slot(t.ticket(again)), Some(again));
        assert_eq!(t.portion_slot(old | 0xFF), None, "no such place");
    }

    /// A child's quota comes from the pool only while the service keeps
    /// its reserve after it.
    #[test]
    fn the_pool_keeps_the_reserve() {
        let child = 512 * 4096;
        assert!(pool_allows(RESERVE + child, child));
        assert!(!pool_allows(RESERVE + child - 1, child));
        assert!(!pool_allows(RESERVE - 1, 0));
    }

    /// A loader that booted: the place loads.
    fn loading(t: &mut Loaders<()>, record: usize) -> u64 {
        let index = t.take(record, 0, 1, ()).unwrap();
        assert_eq!(t.vouches(record), None, "no identity before Boot");
        t.get_mut(index).unwrap().stage = Stage::Loading;
        t.vouches(record).unwrap()
    }

    #[test]
    fn sixteen_places_one_per_record() {
        let mut t = Loaders::<()>::new();
        for record in 1..=LOADERS {
            assert!(t.take(record, 200 + record, 1, ()).is_some());
        }
        assert!(!t.room());
        assert_eq!(t.take(100, 0, 1, ()), None, "the seventeenth waits");
        t.free(3);
        assert_eq!(t.take(4, 0, 1, ()), None, "one place a record");
        assert!(t.take(100, 0, 1, ()).is_some());
        assert_eq!(t.count(), LOADERS);
    }

    /// One parent holds LOADERS_OF_PARENT places at most: the others stay
    /// for the other parents, and a place it frees is its own again.
    #[test]
    fn a_parent_holds_two_places_at_most() {
        let mut t = Loaders::<()>::new();
        for record in 1..=LOADERS_OF_PARENT {
            assert!(t.room_for(7));
            assert!(t.take(record, 7, 1, ()).is_some());
        }
        assert!(!t.room_for(7));
        assert_eq!(t.take(50, 7, 1, ()), None, "a third load of one parent");
        assert!(t.take(50, 8, 1, ()).is_some(), "another parent's");
        t.free(1);
        assert!(t.take(51, 7, 1, ()).is_some());
    }

    #[test]
    fn users_leave_four_places_free() {
        let mut t = Loaders::<()>::new();
        // The record a place loads, and the real user ID of that record.
        let uid_of = |record: usize| {
            Some(if record <= LOADERS_OF_USER {
                1000
            } else {
                1002
            })
        };
        for record in 1..=LOADERS - LOADER_RESERVE {
            assert!(
                t.user_room(uid_of(record).unwrap(), uid_of),
                "place {record}"
            );
            assert!(t.take(record, record + 100, 1, ()).is_some());
        }
        assert!(!t.user_room(1001, uid_of));
        assert!(!t.user_room(65534, uid_of));
        for record in LOADERS - LOADER_RESERVE + 1..=LOADERS {
            assert!(t.user_room(0, uid_of));
            assert!(t.take(record, record + 100, 1, ()).is_some());
        }
        assert!(!t.room());
        t.free(1);
        assert!(t.user_room(0, uid_of) && !t.user_room(1001, uid_of));
    }

    #[test]
    fn one_user_holds_six_places_at_most() {
        let mut t = Loaders::<()>::new();
        let uid_of = |_| Some(1000);
        for record in 1..=LOADERS_OF_USER {
            assert!(t.user_room(1000, uid_of), "place {record}");
            assert!(t.take(record, record + 100, 1, ()).is_some());
        }
        assert!(!t.user_room(1000, uid_of));
        assert!(t.user_room(1001, uid_of), "another user's");
        assert!(t.user_room(0, uid_of));
        // A committed place counts until its Take.
        let slot = t.of(1).unwrap();
        t.get_mut(slot).unwrap().stage = Stage::Loaded;
        t.commit(1).unwrap();
        assert!(!t.user_room(1000, uid_of));
        t.free(1);
        assert!(t.user_room(1000, uid_of));
    }

    /// Places the parent committed (Ready) wait for the child's Take and do
    /// not count against the parent's limit; uncommitted ones still do.
    #[test]
    fn committed_places_do_not_count_against_the_parent() {
        let mut t = Loaders::<()>::new();
        for record in 1..=LOADERS_OF_PARENT {
            assert!(t.take(record, 7, 1, ()).is_some());
            t.get_mut(t.of(record).unwrap()).unwrap().stage = Stage::Loaded;
            t.commit(record).unwrap();
        }
        assert!(t.room_for(7), "two committed places, none loading");
        assert!(t.take(50, 7, 1, ()).is_some());
        assert!(t.take(51, 7, 1, ()).is_some());
        assert!(!t.room_for(7), "two uncommitted places");
        assert_eq!(t.take(52, 7, 1, ()), None);
    }

    /// A stop waits for Take only while the place is committed: a place
    /// that loads stops at once or by the commit's own rule, and a record
    /// without a place stops at once. Taking the place of every committed
    /// record out of the stop is what keeps one parent from freezing all
    /// the places.
    #[test]
    fn a_stop_waits_for_take_only_in_a_committed_place() {
        let mut t = Loaders::<()>::new();
        assert!(!t.waits_for_take(1), "no place");
        for record in 1..=LOADERS {
            let parent = 100 + record;
            assert!(t.take(record, parent, 1, ()).is_some());
            assert!(!t.waits_for_take(record), "booting");
            t.get_mut(t.of(record).unwrap()).unwrap().stage = Stage::Loaded;
            assert!(!t.waits_for_take(record), "loaded");
            t.commit(record).unwrap();
            assert!(t.waits_for_take(record), "committed");
        }
        // Every place is committed and waits for its Take: with the stops
        // deferred, each one frees at its loader's Take, and the pool opens.
        assert!(!t.room());
        for record in 1..=LOADERS {
            t.free(record).unwrap();
            assert!(!t.waits_for_take(record), "taken");
        }
        assert!(t.room());
    }

    /// SetId is kept once, for the record and image of its place, while it
    /// loads; a foreign ticket, a second SetId, another record or image
    /// and a place that committed are refused.
    #[test]
    fn set_id_is_kept_once_for_its_own_attempt() {
        let mut t = Loaders::<()>::new();
        let a = loading(&mut t, 5);
        let b = loading(&mut t, 6);
        assert_eq!(t.set_id(b, 5, 1, (0, 0)), Err(Refused), "another's ticket");
        assert_eq!(t.set_id(a, 5, 2, (0, 0)), Err(Refused), "another image");
        assert_eq!(t.set_id(a ^ 1 << 8, 5, 1, (0, 0)), Err(Refused), "stale");
        assert_eq!(t.set_id(a, 5, 1, (0, 7)), Ok(()));
        assert_eq!(t.set_id(a, 5, 1, (0, 0)), Err(Refused), "a second SetId");
        assert_eq!(t.loaded(5), Ok(()));
        assert_eq!(t.vouches(5), None, "no loader once the image is ready");
        assert_eq!(t.commit(5), Ok(Some((0, 7))));
        assert_eq!(t.vouches(5), None, "no loader after SpawnCommit");
        assert_eq!(t.set_id(b, 6, 1, (0, 0)), Ok(()));
        assert_eq!(t.commit(5), Err(Refused), "one commit");
        assert_eq!(t.set_id(a, 5, 1, (0, 0)), Err(Refused), "after commit");
    }

    /// Condition O4: a set-ID load that failed leaves nothing for the next one, in
    /// the same place, whatever its record: the place's SetId goes with
    /// it and the next attempt has another ticket.
    #[test]
    fn a_failed_set_id_load_leaves_nothing_behind() {
        let mut t = Loaders::<()>::new();
        let first = loading(&mut t, 5);
        assert_eq!(t.set_id(first, 5, 1, (0, 0)), Ok(()));
        assert!(t.free(5).is_some());
        let next = loading(&mut t, 5);
        assert_ne!(next, first);
        assert_eq!(t.loaded(5), Ok(()));
        assert_eq!(t.commit(5), Ok(None), "no IDs from the attempt before");
        assert_eq!(t.set_id(first, 5, 1, (0, 0)), Err(Refused));
    }

    /// A commit before the loader said its image is ready is refused (the
    /// place would wait for a load nobody lets finish), and Ready comes
    /// once, from Loading; an exec stops the uncommitted loads of the
    /// record's children, its own and the committed ones aside.
    #[test]
    fn a_place_commits_only_once_its_image_is_ready() {
        let mut t = Loaders::<()>::new();
        loading(&mut t, 5);
        assert_eq!(t.commit(5), Err(Refused), "before Ready");
        assert_eq!(t.loaded(5), Ok(()));
        assert_eq!(t.loaded(5), Err(Refused), "a second Ready");
        assert_eq!(t.commit(5), Ok(None));
        assert_eq!(t.loaded(9), Err(Refused), "no place");
        let mut t = Loaders::<()>::new();
        t.take(7, 7, 2, ()).unwrap();
        t.take(8, 7, 1, ()).unwrap();
        t.take(9, 3, 1, ()).unwrap();
        assert_eq!(t.uncommitted_of(7).collect::<Vec<_>>(), [8]);
        let index = t.of(8).unwrap();
        t.get_mut(index).unwrap().stage = Stage::Ready;
        assert_eq!(t.uncommitted_of(7).count(), 0, "a committed child loads on");
    }
}
