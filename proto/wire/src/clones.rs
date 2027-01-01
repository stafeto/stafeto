// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The sessions a service gave its clients' children with Clone (spec 2,
//! 3.7; 5c), counted: each takes a slot of the service's channel and room
//! in its table of sessions, so a client has PER_CLIENT of them alive at
//! most and the service N. A clone counts until the end of its last copy
//! (CLIENT_GONE of its label).

/// The live clones of each client at most.
pub const PER_CLIENT: usize = 48;

/// The clients that are not clones themselves (a root: a session that init
/// or the service gave out itself) that count clones at once, at most.
/// Trusted parties choose their labels, so the small table that holds them
/// is walked whole.
pub const ROOTS: usize = 32;

/// The clones of one service that the processes of one user other than 0
/// hold at most, by the real user ID that the process service vouched for
/// (#1835).
pub const USER_MOST: usize = 192;

/// The places of a table of clones that the users other than 0 leave free.
pub const RESERVE: usize = 32;

/// The user of a clone whose request came with no identity that the
/// process service vouches for and no `CLONE_ASKS`: a program of the 0.11
/// series. All of them share UNNAMED_MOST.
pub const UNNAMED: u32 = u32::MAX;

/// The clones of `UNNAMED` at most.
pub const UNNAMED_MOST: usize = PER_CLIENT;

/// The mark of the clone VerifySession gives for a session that is dead or
/// forged. The programs that hold such clones share REPLACEMENT_MOST, and
/// they may take the places of the reserve, so that the clones of the users
/// cannot stop a set-ID start.
pub const REPLACEMENT: u32 = u32::MAX - 1;

/// The clones of `REPLACEMENT` at most: half of the reserve.
pub const REPLACEMENT_MOST: usize = RESERVE / 2;

/// The bit of the count word of CLONE by which a client says it sends its
/// identity when the service asks for it (the pipe and terminal services).
pub const CLONE_ASKS: u32 = 1 << 31;

/// The clones one tree of processes holds at most for a Clone of `user`,
/// where `tree` is the bound of the service. All the logins of a machine are
/// one tree, so a clone that counts for a user has its share and the reserve
/// for bounds and none of the tree. `tree` bounds the clones of an image with
/// no process service, which names no user.
pub const fn tree_most(user: Option<u32>, tree: usize) -> usize {
    match user {
        Some(_) => usize::MAX,
        None => tree,
    }
}

/// The user a Clone counts for, in a service with a process service:
/// `vouched` is the real user ID that it vouched for now, and `asks` says
/// that the request has `CLONE_ASKS`. None: the service answers that it needs
/// the identity, and the client sends the request again. A client with
/// `CLONE_ASKS` never counts as `UNNAMED`, so a Vouch that fails for a moment
/// gives the superuser no small share.
pub const fn clone_user(vouched: Option<u32>, asks: bool) -> Option<u32> {
    match vouched {
        Some(uid) => Some(uid),
        None if asks => None,
        None => Some(UNNAMED),
    }
}

/// The places that one user at its share, the requests with no identity and
/// the reserve leave to the other users, at least.
pub const OTHER_USERS_MIN: usize = 16;

/// The check a service with shares makes of its table of clones at compile
/// time: one user at its share, the requests with no identity and the
/// replacements leave places of the reserve and places for other users.
pub const fn assert_shares(clones: usize) {
    assert!(
        USER_MOST + UNNAMED_MOST + RESERVE + OTHER_USERS_MIN <= clones
            && REPLACEMENT_MOST < RESERVE,
        "the shares and the reserve must fit the table of clones"
    );
}

/// The user each place of a table of N clones counts for, 0 for a place
/// that counts for none: the clones of user 0 have no share to keep, so
/// their places count for none either.
pub struct Shares<const N: usize> {
    of: [u32; N],
}

impl<const N: usize> Default for Shares<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Shares<N> {
    pub const fn new() -> Self {
        Self { of: [0; N] }
    }

    /// The user the clone at `place` counts for, 0 for none.
    pub fn charged(&self, place: usize) -> u32 {
        self.of.get(place).copied().unwrap_or(0)
    }

    /// The places that count for `user`, other than 0. The walk reads each
    /// place once, with no branch on what it reads.
    pub fn held_by(&self, user: u32) -> usize {
        self.of.iter().map(|&of| usize::from(of == user)).sum()
    }

    /// Whether `user` has fewer clones than its share.
    pub fn below_share(&self, user: u32) -> bool {
        let most = match user {
            UNNAMED => UNNAMED_MOST,
            REPLACEMENT => REPLACEMENT_MOST,
            _ => USER_MOST,
        };
        user == 0 || self.held_by(user) < most
    }

    /// Whether `user` may take one of the `free` places of the table: user 0
    /// any of them, a replacement any of them below its share, another one
    /// below its share and above the reserve.
    pub fn room(&self, user: u32, free: usize) -> bool {
        if user == 0 || user == REPLACEMENT {
            return free != 0 && self.below_share(user);
        }
        free > RESERVE && self.below_share(user)
    }

    /// The clone at `place` counts for `user`; None for a service with no
    /// process service to name it.
    pub fn charge(&mut self, place: usize, user: Option<u32>) {
        if let Some(of) = self.of.get_mut(place) {
            *of = user.unwrap_or(0);
        }
    }

    /// The clone at `place` ended.
    pub fn release(&mut self, place: usize) {
        self.charge(place, None);
    }
}

/// The places of a service's table of sessions, and of its table of clones,
/// kept for its root (spec 3.7, issue 575): the root's own session, and the
/// clones a verification through the root makes for the programs a loader
/// starts with a set-ID. Only the root and those clones take them when the
/// ordinary places are all in use, so that a client that fills the table
/// cannot stop a verification. A table has room for them beside its
/// ordinary places: `assert_room` checks that at compile time.
pub const ROOT_PLACES: usize = 4;

/// The places of a table of sessions, besides the share of one tree of
/// processes and the places the root keeps, that the other clients still
/// have when a tree takes all its share: the forks in flight and the
/// services beside the processes. A service that counts its clones by user
/// (`Shares`) has the bound of a tree only in an image with no process
/// service; with one, `RESERVE` is what the other users leave free.
pub const OTHERS_MIN: usize = 64;

/// The check a service with a root makes of its tables at compile time
/// (`const _: () = assert_room(SESSIONS, CLONES, ROOT_CLONES);`): a tree of
/// processes at its share `share` of clones leaves the other clients
/// `OTHERS_MIN` places of the sessions and the root's `ROOT_PLACES`, and
/// the table of clones holds the share and the root's places.
pub const fn assert_room(sessions: usize, clones: usize, share: usize) {
    assert!(
        share + OTHERS_MIN + ROOT_PLACES <= sessions,
        "the share of a tree, the other clients and the root's places must fit the table of sessions"
    );
    assert!(
        share + ROOT_PLACES < clones,
        "the share of a tree and the root's places must fit the table of clones"
    );
    assert!(
        clones <= sessions,
        "a clone that sends a request needs a place of the table of sessions"
    );
}

/// Why a Clone is refused: the client or the service has its most, or the
/// table of roots is full.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Full;

/// The largest table: places are 16 bits, and the free list holds a place
/// plus one, so that zero ends it and an empty table is all zeros (in
/// `.bss`).
const MAX_PLACES: usize = u16::MAX as usize;

/// The count a new clone adds to: a place of the table (the client is a
/// clone) or an entry of the table of roots.
#[derive(Clone, Copy)]
enum Account {
    Place(usize),
    Root(usize),
}

/// The live clones of a service: each one's label and its client's.
///
/// A clone lives in a place of the table, and the place is in its label
/// (`tag | generation << BITS | place`; the service names the tag, `give`
/// counts the generation, so that a label is never given twice). A lookup
/// reads the place of the label and compares the label there: it never
/// walks the table, and a label that a client makes up finds nothing. The
/// count of the clones a clone made sits in its own place; a client that is
/// no clone of this table (a root) has its count in a table of ROOTS
/// entries, whose labels the trusted parties choose. Every operation takes
/// a bounded number of steps, whatever the clients do.
///
/// A place takes 20 bytes: a table of 320 takes 6.4 KB.
pub struct Clones<const N: usize, const BITS: u32 = 16> {
    /// For each place: the label of its clone (0 for a free place), its
    /// client's label, the clones it made as a client, and the place after
    /// it in the list of the places that went (plus one; 0 ends it).
    label: [u64; N],
    client: [u64; N],
    made: [u16; N],
    next: [u16; N],
    /// The first place of that list (plus one; 0 for none), and how many
    /// places were never used: they come after the list. A new table is
    /// all zeros.
    free: u16,
    fresh: u16,
    /// The labels `give` gave so far.
    given: u64,
    /// For each root: its label and the clones it has alive (0 for a free
    /// entry).
    root: [u64; ROOTS],
    root_made: [u16; ROOTS],
    /// The places in use, and which of them hold a clone a verification
    /// through the root made (`give_verified`).
    live: u16,
    verified: [bool; N],
    /// Whether the tree of a client (a place that is a clone, or an entry
    /// of the table of roots) holds a verified clone: it has at most one
    /// at a time.
    place_hold: [bool; N],
    root_hold: [bool; ROOTS],
    /// How the table is filled: 1 once `give` was used, 2 once `adopt` was.
    #[cfg(debug_assertions)]
    mode: u8,
    /// The entries of the table of roots a test counted.
    #[cfg(test)]
    probes: core::cell::Cell<usize>,
}

impl<const N: usize, const BITS: u32> Default for Clones<N, BITS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize, const BITS: u32> Clones<N, BITS> {
    const MASK: u64 = (1 << BITS) - 1;

    pub const fn new() -> Self {
        assert!(N > 0 && N < MAX_PLACES, "places are 16 bits");
        assert!(N as u64 <= Self::MASK + 1, "a place fits the label");
        Self {
            label: [0; N],
            client: [0; N],
            made: [0; N],
            next: [0; N],
            free: 0,
            fresh: 0,
            given: 0,
            root: [0; ROOTS],
            root_made: [0; ROOTS],
            live: 0,
            verified: [false; N],
            place_hold: [false; N],
            root_hold: [false; ROOTS],
            #[cfg(debug_assertions)]
            mode: 0,
            #[cfg(test)]
            probes: core::cell::Cell::new(0),
        }
    }

    /// The places of the table that hold no clone.
    pub fn free_places(&self) -> usize {
        N - usize::from(self.live)
    }

    /// The place of the live clone `label`: the place its bits name, if the
    /// label is the one there.
    pub fn place_of(&self, label: u64) -> Option<usize> {
        let place = (label & Self::MASK) as usize;
        (label != 0 && place < N && self.label[place] == label).then_some(place)
    }

    /// The entry of the table of roots that counts `client`, in one walk
    /// of the table.
    fn root_of(&self, client: u64) -> Option<usize> {
        (0..ROOTS).find(|&i| {
            #[cfg(test)]
            self.probes.set(self.probes.get() + 1);
            self.root_made[i] != 0 && self.root[i] == client
        })
    }

    /// Where `client` counts its clones, if it may have one more with
    /// `most` of its own at most: the one walk of the table of roots that
    /// a Clone makes.
    fn account(&self, client: u64, most: usize) -> Result<Account, Full> {
        if let Some(place) = self.place_of(client) {
            return if usize::from(self.made[place]) < most {
                Ok(Account::Place(place))
            } else {
                Err(Full)
            };
        }
        let mut free = None;
        for i in 0..ROOTS {
            #[cfg(test)]
            self.probes.set(self.probes.get() + 1);
            if self.root_made[i] == 0 {
                free = free.or(Some(i));
            } else if self.root[i] == client {
                return if usize::from(self.root_made[i]) < most {
                    Ok(Account::Root(i))
                } else {
                    Err(Full)
                };
            }
        }
        free.map(Account::Root).ok_or(Full)
    }

    /// Whether `client` may have one clone more.
    pub fn room(&self, client: u64) -> Result<(), Full> {
        self.room_within(client, PER_CLIENT)
    }

    /// Whether `client` may have one clone more with `most` of its own at
    /// most, for a service that counts its clients otherwise (the pipe
    /// service counts the clones of a whole tree of processes).
    pub fn room_within(&self, client: u64, most: usize) -> Result<(), Full> {
        self.account(client, most).map(|_| ())
    }

    /// `room_within` for a client that must leave `keep` places of the
    /// table free (`ROOT_PLACES`, for the root's clones).
    pub fn room_within_keeping(&self, client: u64, most: usize, keep: usize) -> Result<(), Full> {
        if usize::from(self.live) + keep >= N {
            return Err(Full);
        }
        self.room_within(client, most)
    }

    /// A new clone of `client` with a label of its own: `tag` (bits the
    /// service keeps for itself, above the generation), the generation and
    /// the place. Full past the limits. A service that cannot finish the
    /// clone calls `gone` with the label.
    pub fn give(&mut self, tag: u64, client: u64) -> Result<u64, Full> {
        self.give_within(tag, client, PER_CLIENT)
    }

    /// `give` with `most` clones of `client` at most (`room_within`).
    pub fn give_within(&mut self, tag: u64, client: u64, most: usize) -> Result<u64, Full> {
        self.give_within_keeping(tag, client, most, 0)
    }

    /// `give_within` that leaves `keep` places of the table free: Full
    /// when no more than `keep` are. An ordinary client keeps
    /// `ROOT_PLACES`, so that a verification through the root still finds
    /// its clone (`give_verified`).
    pub fn give_within_keeping(
        &mut self,
        tag: u64,
        client: u64,
        most: usize,
        keep: usize,
    ) -> Result<u64, Full> {
        self.give_inner(tag, client, most, keep, false)
    }

    /// A clone a verification through the root makes, charged to `client`
    /// (the root of its tree) with `most` of its own at most. The first
    /// such clone of a tree may take the places the table keeps for the
    /// root, and `is_verified` knows its label, so that its first request
    /// may take a place of the table of sessions kept for the root too. A
    /// tree that holds one already is an ordinary client for the next: it
    /// is Full when only the kept places are free. The mark ends with the
    /// clone (`gone`).
    pub fn give_verified(&mut self, tag: u64, client: u64, most: usize) -> Result<u64, Full> {
        self.give_inner(tag, client, most, ROOT_PLACES, true)
    }

    /// Whether `give_verified` for `client` with `most` would find room.
    pub fn room_verified(&self, client: u64, most: usize) -> Result<(), Full> {
        let account = self.account(client, most)?;
        let keep = if self.holds(account) { ROOT_PLACES } else { 0 };
        if usize::from(self.live) + keep >= N {
            return Err(Full);
        }
        Ok(())
    }

    fn give_inner(
        &mut self,
        tag: u64,
        client: u64,
        most: usize,
        keep: usize,
        verify: bool,
    ) -> Result<u64, Full> {
        #[cfg(debug_assertions)]
        {
            assert!(self.mode & 2 == 0, "a table uses give or adopt, not both");
            self.mode |= 1;
        }
        let account = self.account(client, most)?;
        let first = verify && !self.holds(account);
        let keep = if first { 0 } else { keep };
        if usize::from(self.live) + keep >= N {
            return Err(Full);
        }
        let given = self.given + 1;
        if given >= 1 << (62 - BITS) {
            return Err(Full);
        }
        // A place that went comes first; else the next never used.
        let place = if self.free != 0 {
            let place = usize::from(self.free) - 1;
            self.free = self.next[place];
            place
        } else if usize::from(self.fresh) < N {
            self.fresh += 1;
            usize::from(self.fresh) - 1
        } else {
            return Err(Full);
        };
        self.given = given;
        let label = tag | given << BITS | place as u64;
        self.insert(place, label, client, account);
        if first {
            self.verified[place] = true;
            self.hold(account, true);
        }
        Ok(label)
    }

    /// Whether the tree `account` names holds a verified clone.
    fn holds(&self, account: Account) -> bool {
        match account {
            Account::Place(p) => self.place_hold[p],
            Account::Root(i) => self.root_hold[i],
        }
    }

    fn hold(&mut self, account: Account, on: bool) {
        match account {
            Account::Place(p) => self.place_hold[p] = on,
            Account::Root(i) => self.root_hold[i] = on,
        }
    }

    /// The account of `client` when it counts clones now.
    fn account_of(&self, client: u64) -> Option<Account> {
        self.place_of(client)
            .map(Account::Place)
            .or_else(|| self.root_of(client).map(Account::Root))
    }

    /// The verification through the root gave the live clone `label` back to
    /// a loader as the session of a set-ID program: it counts as one
    /// `give_verified` made when its tree holds none. False when it does
    /// not (the tree holds one already, or `label` is no live clone: an
    /// init client's session has no place here).
    pub fn mark_verified(&mut self, label: u64) -> bool {
        let Some(place) = self.place_of(label) else {
            return false;
        };
        if self.verified[place] {
            return true;
        }
        let Some(account) = self.account_of(self.client[place]) else {
            return false;
        };
        if self.holds(account) {
            return false;
        }
        self.verified[place] = true;
        self.hold(account, true);
        true
    }

    /// The root of the tree `label` belongs to: the client its clone was
    /// charged to, or `label` itself for a session that is no clone.
    pub fn tree_of(&self, label: u64) -> u64 {
        self.client_of(label).unwrap_or(label)
    }

    /// Whether `label` is a live clone that `give_verified` made. A label
    /// is the kernel's report of the handle a request came through, which
    /// only the service makes, so no client claims it.
    pub fn is_verified(&self, label: u64) -> bool {
        self.place_of(label).is_some_and(|p| self.verified[p])
    }

    /// Whether `label` is the service's root session (`root`, its label) or
    /// a live clone a verification through it made: the labels that may
    /// take the places the tables keep for the root.
    pub fn rooted(&self, root: u64, label: u64) -> bool {
        label == root || self.is_verified(label)
    }

    /// The clone `label` of `client` is alive, with a label some other
    /// table made, whose low BITS bits name a place no other clone has.
    /// A table is filled by `give` or by `adopt`, never both: `adopt` does
    /// not take its place from the free list that `give` draws on, so a
    /// mixed table would hand out a place twice (debug builds check it).
    pub fn adopt(&mut self, label: u64, client: u64) -> Result<(), Full> {
        self.adopt_within(label, client, PER_CLIENT)
    }

    /// `adopt` with `most` clones of `client` at most.
    pub fn adopt_within(&mut self, label: u64, client: u64, most: usize) -> Result<(), Full> {
        #[cfg(debug_assertions)]
        {
            assert!(self.mode & 1 == 0, "a table uses give or adopt, not both");
            self.mode |= 2;
        }
        let account = self.account(client, most)?;
        let place = (label & Self::MASK) as usize;
        if label == 0 || place >= N || self.label[place] != 0 {
            return Err(Full);
        }
        self.insert(place, label, client, account);
        Ok(())
    }

    /// The clone `label` of `client` takes `place`.
    fn insert(&mut self, place: usize, label: u64, client: u64, account: Account) {
        match account {
            Account::Place(owner) => self.made[owner] += 1,
            Account::Root(at) => {
                if self.root_made[at] == 0 {
                    self.root_hold[at] = false;
                }
                self.root[at] = client;
                self.root_made[at] += 1;
            }
        }
        self.label[place] = label;
        self.client[place] = client;
        self.made[place] = 0;
        self.verified[place] = false;
        self.place_hold[place] = false;
        self.live += 1;
    }

    /// The clones `client` has alive.
    #[cfg(test)]
    fn own(&self, client: u64) -> usize {
        if let Some(place) = self.place_of(client) {
            usize::from(self.made[place])
        } else {
            self.root_of(client)
                .map_or(0, |i| usize::from(self.root_made[i]))
        }
    }

    /// The client the live clone `label` was made for, if it is one.
    pub fn client_of(&self, label: u64) -> Option<u64> {
        self.place_of(label).map(|place| self.client[place])
    }

    /// The last copy of the clone `label` went.
    pub fn gone(&mut self, label: u64) {
        let Some(place) = self.place_of(label) else {
            return;
        };
        // A client that went before its clone counts nothing any more.
        let client = self.client[place];
        if self.verified[place]
            && let Some(account) = self.account_of(client)
        {
            self.hold(account, false);
        }
        if let Some(owner) = self.place_of(client) {
            self.made[owner] = self.made[owner].saturating_sub(1);
        } else if let Some(at) = self.root_of(client) {
            self.root_made[at] = self.root_made[at].saturating_sub(1);
        }
        self.label[place] = 0;
        self.verified[place] = false;
        self.live -= 1;
        self.next[place] = self.free;
        self.free = place as u16 + 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TAG: u64 = 1 << 63;

    /// Gives clones to `user` in one chain while its share has room: their number.
    fn take<const N: usize>(c: &mut Clones<N>, shares: &mut Shares<N>, user: u32) -> usize {
        let mut made = 0;
        while shares.room(user, c.free_places()) {
            let Ok(label) = c.give_within(TAG, 7, tree_most(Some(user), N - 1)) else {
                break;
            };
            shares.charge(c.place_of(label).unwrap(), Some(user));
            made += 1;
        }
        made
    }

    /// Takes clones of the chain of `root` for `user` while the service admits them, as the
    /// pipe and terminal services do, and returns their number.
    fn take_all(clones: &mut Clones<320>, shares: &mut Shares<320>, root: u64, user: u32) -> usize {
        let most = tree_most(Some(user), 255);
        let mut made = 0;
        while shares.room(user, clones.free_places()) {
            let Ok(label) = clones.give_within(1 << 40, root, most) else {
                break;
            };
            shares.charge(clones.place_of(label).unwrap(), Some(user));
            made += 1;
        }
        made
    }

    #[test]
    fn a_full_tree_of_one_user_leaves_the_tree_to_another_user() {
        let mut clones = Box::new(Clones::<320>::new());
        let mut shares = Box::new(Shares::<320>::new());
        // The superuser's 20 idle children of one tree, then the hog of user 1000 in it.
        for _ in 0..20 {
            let label = clones.give_within(1 << 40, 7, usize::MAX).unwrap();
            shares.charge(clones.place_of(label).unwrap(), Some(0));
        }
        assert_eq!(take_all(&mut clones, &mut shares, 7, 1000), USER_MOST);
        assert_eq!(take_all(&mut clones, &mut shares, 7, UNNAMED), UNNAMED_MOST);
        // 260 of one tree live, past its 255, and user 1001 has what the reserve leaves.
        assert_eq!(
            take_all(&mut clones, &mut shares, 7, 1001),
            320 - RESERVE - 20 - USER_MOST - UNNAMED_MOST
        );
    }

    #[test]
    fn replacements_have_a_small_share_of_their_own_and_use_the_reserve() {
        let mut clones = Box::new(Clones::<320>::new());
        let mut shares = Box::new(Shares::<320>::new());
        take_all(&mut clones, &mut shares, 7, 1000);
        take_all(&mut clones, &mut shares, 7, UNNAMED);
        // Other users fill the table down to the reserve.
        for user in 1001.. {
            if take_all(&mut clones, &mut shares, 7, user) == 0 {
                break;
            }
        }
        assert_eq!(clones.free_places(), RESERVE);
        assert_eq!(
            take_all(&mut clones, &mut shares, 7, REPLACEMENT),
            REPLACEMENT_MOST
        );
        assert_eq!(clones.free_places(), RESERVE - REPLACEMENT_MOST);
        assert!(shares.room(0, clones.free_places()));
    }

    #[test]
    fn a_vouch_that_fails_makes_no_asking_client_unnamed() {
        assert_eq!(clone_user(Some(0), true), Some(0));
        assert_eq!(clone_user(Some(1000), false), Some(1000));
        assert_eq!(clone_user(None, true), None);
        assert_eq!(clone_user(None, false), Some(UNNAMED));
    }

    #[test]
    fn a_user_stops_at_its_share_and_leaves_another_user_room() {
        let (mut c, mut shares) = (Clones::<320>::new(), Shares::<320>::new());
        assert_eq!(take(&mut c, &mut shares, 1000), USER_MOST);
        assert!(shares.room(1001, c.free_places()));
        assert!(shares.room(0, c.free_places()));
        assert!(!shares.room(1000, c.free_places()));
    }

    #[test]
    fn the_requests_with_no_identity_have_one_small_share() {
        let (mut c, mut shares) = (Clones::<320>::new(), Shares::<320>::new());
        assert_eq!(take(&mut c, &mut shares, 1000), USER_MOST);
        assert_eq!(take(&mut c, &mut shares, UNNAMED), UNNAMED_MOST);
        // What one user takes both ways stays below the bound of one tree of the pipe and
        // terminal services (255), so another user of the same tree still has room.
        assert_eq!(USER_MOST + UNNAMED_MOST, 240);
        assert!(shares.room(1001, c.free_places()));
    }

    #[test]
    fn users_other_than_0_leave_the_reserve_to_user_0() {
        let (mut c, mut shares) = (Clones::<320>::new(), Shares::<320>::new());
        take(&mut c, &mut shares, 1000);
        take(&mut c, &mut shares, 1001);
        assert_eq!(c.free_places(), RESERVE);
        for user in [1000, 1001, 1002, UNNAMED] {
            assert!(!shares.room(user, c.free_places()));
        }
        // User 0 takes what is left, past the bound of a tree as well.
        assert_eq!(take(&mut c, &mut shares, 0), RESERVE);
        assert_eq!(c.free_places(), 0);
    }

    #[test]
    fn a_clone_that_counts_for_a_user_has_no_bound_of_a_tree() {
        for user in [Some(0), Some(1000), Some(UNNAMED), Some(REPLACEMENT)] {
            assert_eq!(tree_most(user, 255), usize::MAX);
        }
        assert_eq!(tree_most(None, 255), 255);
        let (mut c, mut shares) = (Clones::<320>::new(), Shares::<320>::new());
        assert_eq!(take(&mut c, &mut shares, 0), 320);
    }

    #[test]
    fn a_share_comes_back_as_clones_end_and_a_new_clone_has_no_user() {
        let (mut c, mut shares) = (Clones::<8>::new(), Shares::<8>::new());
        let label = c.give(TAG, 7).unwrap();
        let place = c.place_of(label).unwrap();
        shares.charge(place, Some(1000));
        assert_eq!(shares.held_by(1000), 1);
        shares.release(place);
        c.gone(label);
        assert_eq!(shares.held_by(1000), 0);
        assert_eq!(c.free_places(), 8);
        // A service with no process service charges nobody.
        shares.charge(0, None);
        assert_eq!(shares.held_by(UNNAMED), 0);
    }

    /// A client has PER_CLIENT live clones: the next is refused until one
    /// goes; the service's N bound all clients.
    /// An empty table is all zeros, so that a static one lies in `.bss`
    /// with none of its bytes in the program's file.
    #[test]
    fn an_empty_table_is_all_zeros() {
        // SAFETY: integers, and a Cell of one in tests.
        let zeros: Clones<8> = unsafe { core::mem::zeroed() };
        let new = Clones::<8>::new();
        assert_eq!(new.label, zeros.label);
        assert_eq!(new.client, zeros.client);
        assert_eq!(new.made, zeros.made);
        assert_eq!(new.next, zeros.next);
        assert_eq!((new.free, new.fresh, new.given), (0, 0, 0));
        assert_eq!(new.root, zeros.root);
        assert_eq!(new.root_made, zeros.root_made);
        assert_eq!((new.live, new.verified), (0, zeros.verified));
    }

    /// The places kept for the root: ordinary clients stop ROOT_PLACES
    /// short of the table's end, a clone a verification makes still comes
    /// while any place is free, and it is known by its label alone.
    #[test]
    fn a_full_table_still_gives_the_root_its_clones() {
        let mut c = Clones::<16>::new();
        let mut ordinary = Vec::new();
        // Many clients, one clone each, so that no client's share ends first.
        for client in 0..(16 - ROOT_PLACES) as u64 {
            assert_eq!(c.room_within_keeping(client, 8, ROOT_PLACES), Ok(()));
            ordinary.push(
                c.give_within_keeping(TAG, client % 3, 16, ROOT_PLACES)
                    .unwrap(),
            );
        }
        assert_eq!(c.give_within_keeping(TAG, 1, 16, ROOT_PLACES), Err(Full));
        assert_eq!(c.room_within_keeping(1, 16, ROOT_PLACES), Err(Full));
        assert!(ordinary.iter().all(|&l| !c.is_verified(l)));
        let mut verified = Vec::new();
        // One tree holds one verified place: four trees take the four.
        for tree in 0..ROOT_PLACES as u64 {
            verified.push(c.give_verified(TAG, 90 + tree, 16).unwrap());
        }
        assert_eq!(c.give_verified(TAG, 99, 16), Err(Full), "the table is full");
        assert!(verified.iter().all(|&l| c.is_verified(l)));
        // A label that is no clone, or one that went, is none of them.
        assert!(!c.is_verified(0) && !c.is_verified(99));
        c.gone(verified[0]);
        assert!(!c.is_verified(verified[0]));
        // The place that went comes back to the ordinary clients only
        // when more than the kept places are free.
        assert_eq!(c.give_within_keeping(TAG, 1, 16, ROOT_PLACES), Err(Full));
        for &l in &ordinary[..ROOT_PLACES] {
            c.gone(l);
        }
        assert!(c.give_within_keeping(TAG, 1, 16, ROOT_PLACES).is_ok());
        // The place of a clone that went carries no mark to the next.
        let again = c.give_within(TAG, 5, 16).unwrap();
        assert!(!c.is_verified(again));
    }

    /// One client at its share is refused while another client still gets a
    /// place, and the places come back when its clones end (CLIENT_GONE of
    /// each label) as a whole tree's do.
    #[test]
    fn a_client_at_its_share_is_refused_and_the_others_are_not() {
        const SHARE: usize = 10;
        let mut c = Clones::<24>::new();
        let mut tree: Vec<u64> = (0..SHARE)
            .map(|_| c.give_within_keeping(TAG, 7, SHARE, ROOT_PLACES).unwrap())
            .collect();
        assert_eq!(
            c.give_within_keeping(TAG, 7, SHARE, ROOT_PLACES),
            Err(Full),
            "the tree of client 7 is at its share"
        );
        assert_eq!(c.room_within_keeping(7, SHARE, ROOT_PLACES), Err(Full));
        let other = c.give_within_keeping(TAG, 8, SHARE, ROOT_PLACES).unwrap();
        // The clients that remain keep the room: the table holds the share,
        // the other client's clone and the root's places, with room over.
        assert!(c.room_within_keeping(9, SHARE, ROOT_PLACES).is_ok());
        // A clone of the tree ends: the share has a place again.
        c.gone(tree.pop().unwrap());
        assert!(c.give_within_keeping(TAG, 7, SHARE, ROOT_PLACES).is_ok());
        // The tree dies: every place comes back, and the other client's
        // clone is untouched.
        for label in tree.drain(..) {
            c.gone(label);
        }
        assert_eq!(c.own(7), 1);
        assert_eq!(c.client_of(other), Some(8));
        assert!(c.give_within_keeping(TAG, 7, SHARE, ROOT_PLACES).is_ok());
    }

    #[test]
    fn the_root_is_its_own_label_and_its_verified_clones() {
        let mut c = Clones::<8>::new();
        let root = TAG | 1 << 60;
        let verified = c.give_verified(TAG, root, 4).unwrap();
        let ordinary = c.give_within(TAG, root, 4).unwrap();
        assert!(c.rooted(root, root));
        assert!(c.rooted(root, verified));
        assert!(!c.rooted(root, ordinary), "a clone of the root's chain");
        // A clone the root gives back to a loader is marked when the tree
        // holds no verified clone, which ends with that clone.
        assert!(!c.mark_verified(ordinary), "the tree holds one");
        c.gone(verified);
        assert!(c.mark_verified(ordinary));
        assert!(c.rooted(root, ordinary));
        assert!(!c.mark_verified(5), "an init client's session has no place");
        assert!(!c.rooted(root, 5), "a label a client holds");
        assert!(!c.rooted(root, verified ^ (1 << 20)), "a label made up");
        assert!(!c.rooted(root, verified));
    }

    /// A tree holds one verified place at a time: the next verification of
    /// it is an ordinary client's, Full when only the kept places are free,
    /// and the place goes back to the reserve when the verified clone ends.
    #[test]
    fn a_tree_holds_one_verified_place_until_that_clone_ends() {
        let mut c = Clones::<12>::new();
        // Ordinary clients of many trees take all but the kept places.
        let ordinary: Vec<u64> = (0..12 - ROOT_PLACES as u64)
            .map(|i| c.give_within_keeping(TAG, 100 + i, 4, ROOT_PLACES).unwrap())
            .collect();
        assert_eq!(c.room_verified(7, 8), Ok(()));
        let first = c.give_verified(TAG, 7, 8).unwrap();
        assert!(c.is_verified(first));
        // The same tree again: refused, and a fresh check says so.
        assert_eq!(c.room_verified(7, 8), Err(Full));
        assert_eq!(c.give_verified(TAG, 7, 8), Err(Full));
        // Another tree has its own.
        let other = c.give_verified(TAG, 8, 8).unwrap();
        assert!(c.is_verified(other));
        // The tree's second clone takes an ordinary place when more than the
        // kept places are free.
        for &l in &ordinary[..3] {
            c.gone(l);
        }
        let second = c.give_verified(TAG, 7, 8).unwrap();
        assert!(!c.is_verified(second), "an ordinary place, no mark");
        // The verified clone ends: the tree may hold a verified place again.
        c.gone(first);
        assert!(!c.is_verified(first));
        assert_eq!(c.room_verified(7, 8), Ok(()));
        let third = c.give_verified(TAG, 7, 8).unwrap();
        assert!(c.is_verified(third));
        c.gone(third);
        c.gone(second);
        // A live clone the root gives back to a loader counts as the tree's
        // one, and only while the tree holds none.
        let plain = c.give_within(TAG, 7, 8).unwrap();
        assert!(c.mark_verified(plain), "the tree holds none");
        let other_plain = c.give_within(TAG, 7, 8).unwrap();
        assert!(!c.mark_verified(other_plain), "the tree holds one");
        assert!(!c.is_verified(other_plain));
        assert!(c.mark_verified(plain), "marked once, true again");
        c.gone(plain);
        assert!(
            c.mark_verified(other_plain),
            "the mark ended with its clone"
        );
    }

    /// A chain of clones charged to the root of its tree stops at the
    /// tree's share, however deep it goes.
    #[test]
    fn a_chain_charged_to_its_tree_stops_at_the_share() {
        const SHARE: usize = 6;
        let mut c = Clones::<40>::new();
        let tree = TAG | 1 << 50;
        let mut last = tree;
        let mut made = 0;
        while let Ok(label) = c.give_within_keeping(TAG, c.tree_of(last), SHARE, ROOT_PLACES) {
            last = label;
            made += 1;
        }
        assert_eq!(made, SHARE);
        assert_eq!(c.tree_of(last), tree);
        // Another tree still gets places.
        assert!(c.give_within_keeping(TAG, 8, SHARE, ROOT_PLACES).is_ok());
    }

    #[test]
    fn the_constants_of_a_service_fit_its_tables() {
        assert_room(320 + ROOT_PLACES, 320 + ROOT_PLACES, 255);
        assert_room(OTHERS_MIN + ROOT_PLACES + 255, 261, 255);
    }

    /// Places come in order while none went, a place that went comes
    /// first, and the table is full after N places.
    #[test]
    fn places_come_fresh_then_gone_ones_first() {
        let mut c = Clones::<4>::new();
        let root = TAG | 1 << 40;
        let a: Vec<u64> = (0..4).map(|_| c.give(TAG, root).unwrap()).collect();
        assert_eq!(
            a.iter().map(|l| l & 0xffff).collect::<Vec<_>>(),
            [0, 1, 2, 3]
        );
        assert!(c.give(TAG, root).is_err());
        c.gone(a[2]);
        c.gone(a[1]);
        assert_eq!(c.give(TAG, root).unwrap() & 0xffff, 1);
        assert_eq!(c.give(TAG, root).unwrap() & 0xffff, 2);
        assert!(c.give(TAG, root).is_err());
    }

    #[test]
    fn clones_are_bounded_per_client_and_in_all() {
        let mut c = Clones::<64>::new();
        let mut mine = Vec::new();
        for _ in 0..PER_CLIENT {
            mine.push(c.give(TAG, 7).unwrap());
        }
        assert_eq!(c.give(TAG, 7), Err(Full), "one more of client 7");
        assert!(c.give(TAG, 8).is_ok(), "another client's");
        c.gone(mine[0]);
        let again = c.give(TAG, 7).unwrap();
        for _ in 0..15 {
            assert!(c.give(TAG, 9).is_ok());
        }
        assert_eq!(c.give(TAG, 10), Err(Full), "the service's 64");
        assert_eq!(c.client_of(again), Some(7));
        assert_eq!(c.client_of(mine[0]), None, "gone");
    }

    /// A label names its place and never repeats: a label of a clone that
    /// went finds nothing, though a new clone took its place; a label made
    /// up finds nothing.
    #[test]
    fn a_label_is_found_only_by_its_clone() {
        let mut c = Clones::<8>::new();
        let old = c.give(TAG, 1).unwrap();
        c.gone(old);
        let new = c.give(TAG, 1).unwrap();
        assert_eq!(new & 0xffff, old & 0xffff, "the place came back");
        assert_ne!(new, old);
        assert_eq!(c.client_of(old), None);
        c.gone(old);
        assert_eq!(c.client_of(new), Some(1), "the old label did not end it");
        for made_up in [0, 1, TAG, TAG | 5, new ^ (1 << 20), new + 1] {
            assert_eq!(c.client_of(made_up), None);
        }
        assert_eq!(c.give_within(TAG, 1, 1), Err(Full));
    }

    /// The clones a clone made count for the clone that made them; they go on
    /// after it went, and nothing is counted twice.
    #[test]
    fn a_clone_counts_the_clones_it_made() {
        let mut c = Clones::<16>::new();
        let a = c.give(TAG, 1).unwrap();
        let b1 = c.give_within(TAG, a, 2).unwrap();
        let b2 = c.give_within(TAG, a, 2).unwrap();
        assert_eq!(c.give_within(TAG, a, 2), Err(Full));
        assert_eq!(c.client_of(b2), Some(a));
        c.gone(b1);
        let b3 = c.give_within(TAG, a, 2).unwrap();
        // The client a goes before its clones: they end without a count.
        c.gone(a);
        c.gone(b2);
        c.gone(b3);
        assert_eq!(c.own(1), 0);
        // Its place is taken again; the old clients' labels count nothing.
        let d = c.give(TAG, 1).unwrap();
        assert_eq!(c.own(d), 0);
        assert_eq!(c.own(1), 1);
    }

    /// The attack on the table it replaces: clients and copies chosen so
    /// that a hashed chain would grow. A lookup reads one place and the
    /// table of roots is walked whole, so no chosen clients lengthen a step
    /// past ROOTS entries, and clients past ROOTS roots are refused.
    #[test]
    fn chosen_clients_do_not_lengthen_a_step() {
        let mut c = Clones::<320>::new();
        let mut labels = Vec::new();
        let mut most = 0;
        let mut step = |c: &Clones<320>, before: usize| {
            most = most.max(c.probes.get() - before);
        };
        // Clients that are labels apart by 4096, a pattern that fills one
        // bucket of a hash: ROOTS of them are admitted, the rest refused.
        for i in 0..400u64 {
            let client = TAG | 1 << 61 | (i * 4096);
            let before = c.probes.get();
            match c.give_within(TAG, client, 320) {
                Ok(label) => labels.push(label),
                Err(Full) => assert!(i as usize >= ROOTS),
            }
            step(&c, before);
        }
        assert_eq!(labels.len(), ROOTS);
        // Clones of one root, made as clients of their own, down to the
        // table's end.
        let mut from = labels[0];
        while let Ok(label) = c.give_within(TAG, from, 1) {
            labels.push(label);
            from = label;
        }
        assert!(c.give_within(TAG, from, 1).is_err());
        for label in labels.iter().copied() {
            let before = c.probes.get();
            let _ = c.client_of(label);
            c.gone(label);
            step(&c, before);
        }
        assert!(c.give(TAG, labels[0]).is_ok());
        assert!(
            most <= ROOTS,
            "a step walked {most} entries of the table of roots"
        );
    }

    /// A long run of random Clone and end steps against a plain list: every
    /// answer is the list's, the places all come back at the end.
    #[test]
    fn follows_a_plain_list_of_clones() {
        const N: usize = 40;
        let mut c = Clones::<N>::new();
        // (label, client)
        let mut list: Vec<(u64, u64)> = Vec::new();
        let mut seed = 0x1234_5678_9abc_def0u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..20_000 {
            // A client is a root (1..=6) or a live clone.
            let client = if list.is_empty() || next() % 3 == 0 {
                1 + next() % 6
            } else {
                list[next() as usize % list.len()].0
            };
            match next() % 3 {
                0 | 1 => {
                    let most = 1 + (next() % 9) as usize;
                    let own = list.iter().filter(|(_, k)| *k == client).count();
                    let expect_full = own >= most || list.len() >= N;
                    let got = c.give_within(TAG, client, most);
                    assert_eq!(got.is_err(), expect_full);
                    if let Ok(label) = got {
                        assert!(!list.iter().any(|(l, _)| *l == label));
                        list.push((label, client));
                    }
                }
                _ if !list.is_empty() => {
                    let (label, _) = list.swap_remove(next() as usize % list.len());
                    c.gone(label);
                    c.gone(label);
                }
                _ => {}
            }
            for &(label, k) in &list {
                assert_eq!(c.client_of(label), Some(k));
            }
            let probe = list.first().map_or(7, |(l, _)| l ^ 1);
            assert_eq!(c.client_of(probe), None);
        }
        for (label, _) in list.drain(..) {
            c.gone(label);
        }
        for k in 1..=6 {
            assert_eq!(c.own(k), 0);
        }
        for i in 0..N as u64 {
            assert!(c.give_within(TAG, 1_000_000 + i, 1).is_ok() || i as usize >= ROOTS);
        }
    }

    /// `adopt` takes the label of another table, whose low bits name the
    /// place: a place taken twice or out of the table is refused.
    #[test]
    fn adopt_takes_the_place_a_label_names() {
        let mut c = Clones::<8, 9>::new();
        let label = TAG | (3 << 9) | 5;
        assert_eq!(c.adopt(label, 1), Ok(()));
        assert_eq!(
            c.adopt(TAG | (4 << 9) | 5, 1),
            Err(Full),
            "place 5 is taken"
        );
        assert_eq!(c.adopt(TAG | 8, 1), Err(Full), "place 8 is out");
        assert_eq!(c.client_of(label), Some(1));
        assert_eq!(c.place_of(label), Some(5));
        c.gone(label);
        assert_eq!(c.adopt(TAG | (4 << 9) | 5, 1), Ok(()));
    }

    /// Mixing the two ways to fill a table is a mistake that debug builds
    /// stop.
    #[test]
    #[should_panic(expected = "give or adopt")]
    fn give_and_adopt_do_not_mix() {
        let mut c = Clones::<8, 9>::new();
        assert_eq!(c.adopt(TAG | 3, 1), Ok(()));
        let _ = c.give(TAG, 1);
    }
}
