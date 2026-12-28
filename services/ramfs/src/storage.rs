// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! One bounded inode namespace with boot-backed bytes and paid overlays.
//! Reservations retain their expenditure root until cancellation or reclamation.

#[path = "layers.rs"]
pub mod layers;
#[path = "namespace.rs"]
pub mod namespace;

use crate::tree::Tree;
use proto_fs::{NO_ENTRY, NO_SPACE};

pub const INODES: usize = 256;
pub const DENTRIES: usize = 512;
pub const PAGES: usize = 4096;
pub const PAGE: usize = 4096;
pub const FILE_PAGES: usize = 2048;
pub const INODE_SHARE: u16 = 192;
pub const DENTRY_SHARE: u16 = 384;
pub const PAGE_SHARE: u16 = 3072;
/// The descriptions one root may hold: three quarters of the service's, as the shares of
/// inodes, names and pages are.
pub const DESCRIPTION_SHARE: u16 = 6144;
pub const ROOTS: usize = 320;
pub const PREPARATIONS: usize = 128;
pub const PREPARATION_SHARE: u16 = 96;
/// The places of the boot space, the "places of the image" `b`: the entries of the table
/// of the system (`b` below `ENTRIES_MAX`), then the entries of the layers (`LAYER_SLOTS`),
/// then the directories that layers created (`LAYER_DIRS`). Place `b` has its node in
/// `nodes[5 + b]` and its name in `originals[4 + b]`.
pub const ENTRIES_MAX: usize = bootimg::rootfs::ENTRIES_MAX;
/// The entries of all layers at once.
pub const LAYER_SLOTS: usize = 4096;
/// The directories that layers created and no other name had: a layer's directory whose
/// path exists merges into it and takes none of these.
pub const LAYER_DIRS: usize = 256;
pub const BOOT_SPACE: usize = ENTRIES_MAX + LAYER_SLOTS + LAYER_DIRS;
pub const ORIGINALS: usize = BOOT_SPACE + 5;
/// The entries of `originals` that are names: the four fixed ones and the places of the
/// image. The names the users make start here (`dentries[i]` is entry `ORIGINAL_ENTRIES + i`).
pub const ORIGINAL_ENTRIES: usize = ORIGINALS - 1;
pub const NODES: usize = ORIGINALS + INODES;
/// A bound for the length of a chain of parents: the nodes of the system's table and of the
/// users, as before the layers. A path is 511 bytes at most, so the chain of a layer's
/// directory is 255 names deep at most, and the chains of the users are bounded by `INODES`.
pub const DEPTH_NODES: usize = ENTRIES_MAX + 5 + INODES;
pub const NONE: u16 = u16::MAX;
/// Heads of the name chains: one per bucket of (parent, name).
pub const BUCKETS: usize = 2048;
/// Links of a chain a resolution step follows.
pub const CHAIN_PORTION: usize = 8;
/// Entries of the name index: the boot entries then the dynamic ones.
const NAME_ENTRIES: usize = ORIGINALS + DENTRIES;
pub const FIFO: u32 = 4;
pub const SYMLINK: u32 = 5;
/// A node a bound socket of the pipe service names (stat: S_IFSOCK).
pub const SOCK: u32 = 6;
/// Links of the list of the names of a directory a step walks to find a position.
pub const LIST_PORTION: usize = 256;

/// Where the walk of the list of a directory to a position ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Walk {
    /// The entry after the position.
    Found(usize),
    /// No name after the position.
    End,
    /// The portion is spent; this entry stands before the position.
    More(u16),
}

/// The bucket of a name in a directory. The function is fixed; a local user
/// who finds colliding names only returns the cost to the length of the
/// table, which is the cost before the index.
pub(crate) fn name_bucket(parent: Token, name: &[u8]) -> usize {
    #[cfg(test)]
    if let Some(bucket) = tests_support::FORCED_BUCKET.with(|b| b.get()) {
        return bucket;
    }
    let mut hash: u32 = 0x811c_9dc5 ^ u32::from(parent.slot);
    for &byte in name {
        hash = (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193);
    }
    ((hash ^ (hash >> 15)) as usize) & (BUCKETS - 1)
}
/// `dst` gets the bytes of `src` (the same length). On AArch64 the bulk goes by pairs of words, 32
/// bytes at a time, which avoids the freestanding byte copy of `copy_from_slice` at
/// `opt-level = "s"` (about three ticks a byte under -icount): a read of the portion of a file
/// with private pages stays within the step the design allows.
fn copy_bytes(src: &[u8], dst: &mut [u8]) {
    assert_eq!(src.len(), dst.len());
    #[cfg(not(target_arch = "aarch64"))]
    let copied = 0;
    #[cfg(target_arch = "aarch64")]
    let mut copied = 0;
    #[cfg(target_arch = "aarch64")]
    while copied + 32 <= src.len() {
        // SAFETY: every scalar word pair stays inside both checked slices. AArch64
        // normal-memory loads and stores support unaligned addresses; the slices are distinct
        // borrows, so they do not overlap.
        unsafe {
            core::arch::asm!(
                "ldp {a}, {b}, [{source}]",
                "ldp {c}, {d}, [{source}, #16]",
                "stp {a}, {b}, [{destination}]",
                "stp {c}, {d}, [{destination}, #16]",
                source = in(reg) src.as_ptr().add(copied),
                destination = in(reg) dst.as_mut_ptr().add(copied),
                a = out(reg) _, b = out(reg) _, c = out(reg) _, d = out(reg) _,
                options(nostack, preserves_flags),
            );
        }
        copied += 32;
    }
    dst[copied..].copy_from_slice(&src[copied..]);
}

#[cfg(test)]
pub(crate) mod tests_support {
    extern crate std;
    use std::cell::Cell;
    std::thread_local! {
        /// A test puts every name into one bucket.
        pub static FORCED_BUCKET: Cell<Option<usize>> = const { Cell::new(None) };
        pub static COOKIE_LINKS: Cell<usize> = const { Cell::new(0) };
    }
    #[test]
    fn guest_collision_hash_fixtures_match_the_service() {
        for (slot, name, wanted) in [
            (0, &b"a"[..], 308),
            (1, &b"c3477"[..], 308),
            (17, &b"pending"[..], 968),
            (29, &b"c792"[..], 968),
        ] {
            assert_eq!(
                super::name_bucket(
                    super::Token {
                        slot,
                        generation: 1
                    },
                    name
                ),
                wanted
            );
        }
    }
    /// A name of the bucket of `name` in `parent`, another than `name`.
    pub(crate) fn same_bucket(parent: super::Token, name: &[u8]) -> std::vec::Vec<u8> {
        let wanted = super::name_bucket(parent, name);
        (0..)
            .map(|i| std::format!("c{i}").into_bytes())
            .find(|candidate| candidate != name && super::name_bucket(parent, candidate) == wanted)
            .expect("a name of the bucket")
    }
    /// A name that does not share the bucket of `name` in `parent`.
    pub(crate) fn other_bucket(parent: super::Token, name: &[u8]) -> std::vec::Vec<u8> {
        let wanted = super::name_bucket(parent, name);
        (0..)
            .map(|i| std::format!("o{i}").into_bytes())
            .find(|candidate| super::name_bucket(parent, candidate) != wanted)
            .expect("a name of another bucket")
    }
    /// Every name goes into one bucket while the guard lives.
    pub(crate) struct OneBucket;
    impl OneBucket {
        pub(crate) fn new() -> Self {
            FORCED_BUCKET.with(|b| b.set(Some(5)));
            Self
        }
    }
    impl Drop for OneBucket {
        fn drop(&mut self) {
            FORCED_BUCKET.with(|b| b.set(None));
        }
    }
}

pub fn canonical(tree: &Tree<'_>, n: u16) -> u16 {
    tree.canonical(n)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Token {
    pub slot: u16,
    pub generation: u64,
}
pub const ROOT: Token = Token {
    slot: 0,
    generation: 1,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Root {
    pub id: u64,
    pub generation: u64,
}
pub const BOOT_ROOT: Root = Root {
    id: 0,
    generation: 1,
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub inodes: u16,
    pub dentries: u16,
    pub pages: u16,
    pub descriptions: u16,
}
impl Usage {
    const EMPTY: Self = Self {
        inodes: 0,
        dentries: 0,
        pages: 0,
        descriptions: 0,
    };
}
/// A linear retention of the exact expenditure account until lock debt is returned.
#[derive(Debug, PartialEq, Eq)]
pub struct LockAnchor {
    index: u16,
    key: Root,
}
impl LockAnchor {
    pub const fn index(&self) -> u16 {
        self.index
    }
    pub const fn root(&self) -> Root {
        self.key
    }
}
/// One physically allocated page retains its exact expenditure account.
#[derive(Debug)]
pub struct LockPage {
    physical: u16,
    anchor: LockAnchor,
}
impl LockPage {
    pub const fn physical(&self) -> u16 {
        self.physical
    }
    pub const fn payer(&self) -> u16 {
        self.anchor.index()
    }
    pub const fn root(&self) -> Root {
        self.anchor.root()
    }
}
/// The most lock pages that wait for the maintenance to release them: every entry is a distinct
/// physical page, so the stack of all the pages cannot overflow and no request ever releases a
/// page itself.
pub const PARK_MAX: usize = PAGES;
/// The pages the maintenance releases in one turn (`Storage::release_parked_turn`).
pub const PARK_TURN: usize = 16;

/// A parked lock page: the physical page and the index of the account that pays for it.
#[derive(Clone, Copy)]
struct ParkedPage {
    physical: u16,
    payer: u16,
}
impl ParkedPage {
    const EMPTY: Self = Self {
        physical: 0,
        payer: 0,
    };
}
#[derive(Clone, Copy)]
struct Account {
    key: Root,
    usage: Usage,
    pending: u16,
    lock_refs: u16,
    /// The pages of `usage.pages` that wait on the parking stack: still paid by this account,
    /// owed to nobody's quota (`live_pages`).
    parked: u16,
}
impl Account {
    /// The pages the account's quota and reports count: the paid pages less the parked ones.
    fn live_pages(&self) -> u16 {
        self.usage.pages - self.parked
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pin {
    Fd,
    Cwd,
    Image,
    Pending,
    Parent,
    Lock,
}
pub const PIN_KINDS: usize = 6;
impl Pin {
    const fn index(self) -> usize {
        self as usize
    }
}

#[derive(Clone, Copy)]
pub struct Node {
    pub generation: u64,
    pub kind: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub links: u32,
    pub parent: Token,
    pub length: u64,
    /// Payload changes are independent of namespace proof invalidation.
    pub data_generation: u64,
    /// Shrinking never makes truncated boot bytes visible after a later extension.
    pub boot_visible_length: u64,
    pub times: [proto_fs::Timestamp; 3],
    pub pins: [u16; PIN_KINDS],
    /// The boot entry (canonical for regular hard links), or NONE for fixed nodes.
    pub boot: u16,
    overlay: u16,
    reclaim: bool,
    orphan_parent: bool,
    /// Published names directly in this directory (zero for other kinds).
    pub names: u16,
    /// The entry that names this directory (a directory has one name), or NONE.
    pub name_entry: u16,
    /// Raised by every change of the names of the directory (a model of the
    /// listing is stale after it).
    pub name_gen: u32,
    /// Raised by a change of the mode or the owner of the directory: a walk
    /// that stands in it checks its search permission again.
    pub access_gen: u32,
}
impl Node {
    const EMPTY: Self = Self {
        generation: 0,
        kind: 0,
        mode: 0,
        uid: 0,
        gid: 0,
        links: 0,
        parent: ROOT,
        length: 0,
        data_generation: 0,
        boot_visible_length: 0,
        times: [proto_fs::Timestamp::ZERO; 3],
        pins: [0; PIN_KINDS],
        boot: NONE,
        overlay: NONE,
        reclaim: false,
        orphan_parent: false,
        names: 0,
        name_entry: NONE,
        name_gen: 0,
        access_gen: 0,
    };
    pub fn live(&self) -> bool {
        self.kind != 0 && !self.reclaim
    }
    fn retained(&self) -> bool {
        self.links != 0 || self.pins.iter().any(|&n| n != 0)
    }
}
fn boot_sectors(logical: usize, visible_length: u64) -> u16 {
    visible_length
        .saturating_sub((logical * PAGE) as u64)
        .min(PAGE as u64)
        .div_ceil(512) as u16
}

#[derive(Clone, Copy)]
struct Overlay {
    node: u16,
    root: u16,
    pages: [u16; FILE_PAGES],
    group_tail: [u16; FILE_PAGES / 64],
    head: u16,
    mapped_count: u16,
    shadow_boot_sectors: u16,
}
impl Overlay {
    const EMPTY: Self = Self {
        node: NONE,
        root: NONE,
        pages: [NONE; FILE_PAGES],
        group_tail: [NONE; FILE_PAGES / 64],
        head: NONE,
        mapped_count: 0,
        shadow_boot_sectors: 0,
    };
    /// At most 63 mapping cells and 31 previous group tails are inspected.
    fn predecessor(&self, logical: usize) -> u16 {
        let group = logical / 64;
        for index in (group * 64..logical).rev() {
            if self.pages[index] != NONE {
                return self.pages[index];
            }
        }
        for index in (0..group).rev() {
            if self.group_tail[index] != NONE {
                return self.group_tail[index];
            }
        }
        NONE
    }

    fn initialize(&mut self, node: u16, root: u16) {
        self.pages.fill(NONE);
        self.group_tail.fill(NONE);
        self.head = NONE;
        self.mapped_count = 0;
        self.shadow_boot_sectors = 0;
        self.node = node;
        self.root = root;
    }
}
/// A detached chain: its pages are no account's any more (the charge went when the chain was
/// retired) and wait, `count` of them, to go to the free list, one at a time by the
/// maintenance.
#[derive(Clone, Copy)]
struct RetiredPages {
    head: u16,
    count: u16,
}
impl RetiredPages {
    const EMPTY: Self = Self {
        head: NONE,
        count: 0,
    };
}

#[derive(Clone, Copy)]
struct Dentry {
    parent: Token,
    node: Token,
    name: [u8; 255],
    len: u8,
    root: u16,
    reserved: bool,
    cookie: u64,
}
impl Dentry {
    const EMPTY: Self = Self {
        parent: ROOT,
        node: ROOT,
        name: [0; 255],
        len: 0,
        root: NONE,
        reserved: false,
        cookie: 0,
    };
}
#[derive(Clone, Copy)]
struct Original {
    parent: Token,
    node: Token,
    /// A place that has no name: not in use, or a directory that merged into another.
    hidden: bool,
    /// The position of the name in its directory. The fixed names and the entries of the
    /// system's table have `3 + index`; a name a layer brings takes the next one of the
    /// service, which is above every position already given.
    cookie: u64,
}
impl Original {
    const EMPTY: Self = Self {
        parent: ROOT,
        node: ROOT,
        hidden: true,
        cookie: 0,
    };
}

/// Filesystem capacity uses the immutable canonical boot population and paid pools.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileSystemInfo {
    pub block_size: u64,
    pub fragment_size: u64,
    pub blocks: u64,
    pub free_blocks: u64,
    pub available_blocks: u64,
    pub files: u64,
    pub free_files: u64,
    pub available_files: u64,
    pub filesystem_id: u64,
    pub flags: u64,
    pub name_max: u64,
}

/// The tables are initialized in BSS. Data pages come from one Memory object.
pub struct State {
    pub nodes: [Node; NODES],
    originals: [Original; ORIGINALS],
    next_cookie: u64,
    boot_files: u64,
    boot_blocks: u64,
    overlays: [Overlay; INODES],
    dentries: [Dentry; DENTRIES],
    accounts: [Option<Account>; ROOTS],
    inode_free: [u16; INODES],
    inode_len: usize,
    dentry_free: [u16; DENTRIES],
    dentry_len: usize,
    page_free: [u16; PAGES],
    page_len: usize,
    generations: [u64; INODES],
    pub epoch: u64,
    /// The name below the root that another service owns (init's `mount=` argument): the length
    /// and the bytes. A walk that reaches it ends in a redirect. Length 0 is no mount.
    mount_len: u8,
    mount: [u8; MOUNT_MAX],
    /// The image's root may be layered (init's `layered` argument). Only after GUARD (`guarded`) are
    /// the links and the `..` of a POSIX session's walk the layer service's to expand
    /// (`Resolve::bounce_layered`) and its writes outside the pass-through names refused
    /// (`Resolve::guard_layered`): a machine with no data volume never gets GUARD, and its root is
    /// this service's alone, links included.
    layered: bool,
    /// The write guard is on (GUARD of the layer service, after its READY): only then does a
    /// walk of a POSIX session refuse the writes outside the pass-through names. Zero at the start.
    guarded: bool,
    pending: [Option<Reservation>; PREPARATIONS],
    preparation_used: u16,
    reclaim_queue: [u16; INODES],
    reclaim_head: usize,
    reclaim_len: usize,
    retired: [RetiredPages; PAGES],
    retired_head: usize,
    retired_len: usize,
    /// The pages of all the chains of the FIFO: free in all but the list they are on.
    retired_pages: usize,
    retired_turn: bool,
    /// The lock pages that the table of locks emptied and the maintenance has not released yet:
    /// each is still charged to its payer, which keeps the account alive with the page's anchor.
    parked: [ParkedPage; PARK_MAX],
    parked_len: usize,
    page_next: [u16; PAGES],
    page_logical: [u16; PAGES],
    name_heads: [u16; BUCKETS],
    /// Changes of each bucket, a name that came or left (wrapping). A proof
    /// of a name, that it is there or is not, holds while the count of its
    /// bucket stays; a walk in a chain starts the component again when it
    /// changes.
    bucket_stamps: [u32; BUCKETS],
    name_next: [u16; NAME_ENTRIES],
    name_prev: [u16; NAME_ENTRIES],
    child_next: [u16; NAME_ENTRIES],
    child_prev: [u16; NAME_ENTRIES],
    /// First and last entry of the names in each node that is a directory.
    children: [[u16; 2]; NODES],
    /// The layers: package files shown as names of the tree.
    pub(crate) layers: layers::Layers,
}
impl State {
    pub const fn new() -> Self {
        Self {
            nodes: [Node::EMPTY; NODES],
            originals: [Original::EMPTY; ORIGINALS],
            next_cookie: (3 + ORIGINALS) as u64,
            boot_files: 0,
            boot_blocks: 0,
            overlays: [Overlay::EMPTY; INODES],
            dentries: [Dentry::EMPTY; DENTRIES],
            accounts: [None; ROOTS],
            inode_free: [0; INODES],
            inode_len: INODES,
            dentry_free: [0; DENTRIES],
            dentry_len: DENTRIES,
            page_free: [0; PAGES],
            page_len: PAGES,
            generations: [0; INODES],
            epoch: 1,
            mount_len: 0,
            mount: [0; MOUNT_MAX],
            layered: false,
            guarded: false,
            pending: [None; PREPARATIONS],
            preparation_used: 0,
            reclaim_queue: [0; INODES],
            reclaim_head: 0,
            reclaim_len: 0,
            retired: [RetiredPages::EMPTY; PAGES],
            retired_head: 0,
            retired_len: 0,
            retired_pages: 0,
            retired_turn: false,
            parked: [ParkedPage::EMPTY; PARK_MAX],
            parked_len: 0,
            page_next: [NONE; PAGES],
            page_logical: [0; PAGES],
            name_heads: [NONE; BUCKETS],
            bucket_stamps: [0; BUCKETS],
            name_next: [NONE; NAME_ENTRIES],
            name_prev: [NONE; NAME_ENTRIES],
            child_next: [NONE; NAME_ENTRIES],
            child_prev: [NONE; NAME_ENTRIES],
            children: [[NONE; 2]; NODES],
            layers: layers::Layers::new(),
        }
    }
}
/// The longest name of a mount, bytes.
pub const MOUNT_MAX: usize = 24;

impl State {
    /// Gives the name below the root that another service owns; false for a name that is no single
    /// component of a path.
    pub fn set_mount(&mut self, name: &[u8]) -> bool {
        if name.is_empty()
            || name.len() > MOUNT_MAX
            || name.iter().any(|&byte| byte == b'/' || byte == 0)
            || name == b"."
            || name == b".."
        {
            return false;
        }
        self.mount[..name.len()].copy_from_slice(name);
        self.mount_len = name.len() as u8;
        true
    }

    /// The root is layered: the layer service decides its names.
    pub fn set_layered(&mut self, layered: bool) {
        self.layered = layered;
    }

    pub fn layered(&self) -> bool {
        self.layered
    }

    /// Switches the write guard on, for good (GUARD). False when the root is not layered.
    pub fn set_guarded(&mut self) -> bool {
        self.guarded |= self.layered;
        self.layered
    }

    /// The links and the `..` of a POSIX walk end in a redirect to the layer service: after GUARD
    /// as well (a machine with no data volume never gets it, and follows its links itself). The
    /// break `break-ramfs-bounce-early` has it on for any layered root.
    pub fn bouncing(&self) -> bool {
        if cfg!(feature = "break-ramfs-bounce-early") {
            self.layered
        } else {
            self.guarded()
        }
    }

    /// The write guard is on: the root is layered and the layer service said GUARD (or the break
    /// `break-ramfs-guard-early` has it on from the start).
    pub fn guarded(&self) -> bool {
        self.layered && (self.guarded || cfg!(feature = "break-ramfs-guard-early"))
    }

    /// The name of the mount, when there is one.
    pub fn mount(&self) -> Option<&[u8]> {
        (self.mount_len != 0).then(|| &self.mount[..self.mount_len as usize])
    }

    pub fn initialize(&mut self) {
        self.nodes.fill(Node::EMPTY);
        self.boot_files = 0;
        self.boot_blocks = 0;
        self.originals.fill(Original::EMPTY);
        self.overlays.fill(Overlay::EMPTY);
        self.dentries.fill(Dentry::EMPTY);
        self.accounts.fill(None);
        self.pending.fill(None);
        self.inode_len = INODES;
        self.dentry_len = DENTRIES;
        self.page_len = PAGES;
        self.epoch = 1;
        self.next_cookie = (3 + ORIGINALS) as u64;
        self.preparation_used = 0;
        self.retired.fill(RetiredPages::EMPTY);
        self.retired_head = 0;
        self.retired_len = 0;
        self.retired_pages = 0;
        self.retired_turn = false;
        self.parked.fill(ParkedPage::EMPTY);
        self.parked_len = 0;
        self.name_heads.fill(NONE);
        self.bucket_stamps.fill(0);
        self.name_next.fill(NONE);
        self.name_prev.fill(NONE);
        self.child_next.fill(NONE);
        self.child_prev.fill(NONE);
        self.children.fill([NONE; 2]);
        self.layers.initialize();
    }
}
impl Default for State {
    fn default() -> Self {
        Self::new()
    }
}

/// An allocated inode/name pair remains unpublished until commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reservation {
    pub token: Token,
    dentry: u16,
    epoch: u64,
    /// The bucket of the name and its count when the name was reserved: the
    /// proof that the name was not there.
    bucket: u16,
    stamp: u32,
    name_gen: u32,
    place: u16,
    root: u16,
}

impl Reservation {
    pub fn charge(&self) -> u16 {
        self.root
    }
}

pub struct Storage<'a> {
    pub state: &'a mut State,
    data: &'a mut [u8],
    pub tree: Option<Tree<'a>>,
}

#[derive(Clone, Copy)]
struct TempPage {
    physical: u16,
    logical: u16,
    ready: bool,
}
impl TempPage {
    const EMPTY: Self = Self {
        physical: NONE,
        logical: NONE,
        ready: false,
    };
}

pub(crate) struct DataWrite {
    token: Token,
    generation: u64,
    overlay: u16,
    private_overlay: bool,
    root: u16,
    pages: [TempPage; 2],
    predecessor: u16,
    predecessor_ready: bool,
    pub offset: u64,
    pub count: usize,
    committed: bool,
    canceled: bool,
}

pub(crate) struct DataTruncate {
    token: Token,
    generation: u64,
    old_length: u64,
    pub length: u64,
    overlay: u16,
    root: u16,
    tail: TempPage,
    scan: usize,
    detached: usize,
    last_keep: u16,
    first_retired: u16,
    mapped_count: u16,
    shadow_boot_sectors: u16,
    boot_visible_length: u64,
    committed: bool,
    canceled: bool,
}

impl Storage<'_> {
    /// Publish one initialized page into the increasing logical chain.
    fn link_page(&mut self, index: usize, logical: usize, page: u16, predecessor: u16) {
        let overlay = &mut self.state.overlays[index];
        let successor = if predecessor == NONE {
            overlay.head
        } else {
            self.state.page_next[predecessor as usize]
        };
        self.state.page_next[page as usize] = successor;
        self.state.page_logical[page as usize] = logical as u16;
        overlay.pages[logical] = page;
        if predecessor == NONE {
            overlay.head = page;
        } else {
            self.state.page_next[predecessor as usize] = page;
        }
        let group = logical / 64;
        let old_tail = overlay.group_tail[group];
        if old_tail == NONE || (self.state.page_logical[old_tail as usize] as usize) < logical {
            overlay.group_tail[group] = page;
        }
    }

    fn io_generation(&self, token: Token, generation: u64) -> Result<(), u32> {
        if self.node(token)?.data_generation != generation {
            return Err(proto_fs::STALE_PROOF);
        }
        Ok(())
    }

    fn io_preflight(&self, token: Token) -> Result<(), u32> {
        self.node(token)?
            .data_generation
            .checked_add(1)
            .ok_or(NO_SPACE)?;
        Ok(())
    }

    /// The pages a request may count on: the free list and the retired FIFO behind it (a retired
    /// page is owed by no account, so the quota of an account admits it).
    fn free_pages(&self) -> usize {
        self.state.page_len + self.state.retired_pages + self.state.parked_len
    }
    /// Makes sure the free list holds a page when `free_pages` is not zero: with the list empty,
    /// one retired page moves to it (one step), so a request does not wait for the maintenance.
    fn ready_page(&mut self) {
        if self.state.page_len == 0 && self.state.retired_len != 0 {
            self.reclaim_retired_page();
        } else if self.state.page_len == 0 && self.state.parked_len != 0 {
            self.release_parked_page();
        }
    }
    fn io_take_page(&mut self, root: u16, logical: usize) -> TempPage {
        self.ready_page();
        self.state.page_len -= 1;
        let physical = self.state.page_free[self.state.page_len];
        self.state.accounts[root as usize]
            .as_mut()
            .expect("paid root")
            .usage
            .pages += 1;
        TempPage {
            physical,
            logical: logical as u16,
            ready: false,
        }
    }

    fn io_free_page(&mut self, root: u16, page: &mut TempPage) {
        self.state.page_free[self.state.page_len] = page.physical;
        self.state.page_len += 1;
        self.uncharge(root as usize, |usage| &mut usage.pages);
        *page = TempPage::EMPTY;
    }

    fn io_initialize_page(&mut self, token: Token, page: &mut TempPage, source: u16) {
        let destination = page.physical as usize * PAGE;
        if source != NONE {
            let source = source as usize * PAGE;
            self.data.copy_within(source..source + PAGE, destination);
        } else {
            let boot = self.boot_bytes(token);
            let at = page.logical as usize * PAGE;
            let amount = boot.len().saturating_sub(at).min(PAGE);
            let data = &mut self.data[destination..destination + PAGE];
            data[..amount].copy_from_slice(&boot[at.min(boot.len())..at.min(boot.len()) + amount]);
            data[amount..].fill(0);
        }
        page.ready = true;
    }

    pub(crate) fn prepare_data_write(
        &mut self,
        token: Token,
        root: Root,
        offset: u64,
        requested: usize,
    ) -> Result<DataWrite, u32> {
        self.io_preflight(token)?;
        let capacity = (FILE_PAGES * PAGE) as u64;
        if offset >= capacity {
            return Err(proto_fs::FILE_TOO_LARGE);
        }
        offset
            .checked_add(requested as u64)
            .filter(|end| *end <= i64::MAX as u64)
            .ok_or(proto_fs::OFFSET_OVERFLOW)?;
        let existing = self.node(token)?.overlay;
        let account = if existing == NONE {
            self.account(root)?
        } else {
            self.state.overlays[existing as usize].root as usize
        };
        let span = requested.min((capacity - offset) as usize);
        self.reclaim_short(account, span.div_ceil(PAGE) + 1);
        let usage = self.live_usage(account);
        if existing == NONE && (self.state.inode_len == 0 || usage.inodes == INODE_SHARE) {
            return Err(NO_SPACE);
        }
        let mut credit = self.free_pages().min((PAGE_SHARE - usage.pages) as usize);
        let wanted = requested.min((capacity - offset) as usize);
        let mut count = 0;
        while count < wanted {
            let at = offset as usize + count;
            let amount = (PAGE - at % PAGE).min(wanted - count);
            let missing =
                existing == NONE || self.state.overlays[existing as usize].pages[at / PAGE] == NONE;
            if missing {
                if credit == 0 {
                    break;
                }
                credit -= 1;
            }
            count += amount;
        }
        if count == 0 {
            return Err(NO_SPACE);
        }
        let overlay = if existing == NONE {
            self.state.inode_len -= 1;
            let slot = self.state.inode_free[self.state.inode_len];
            // Free overlays have no mapped pages; reclamation cleared each entry.
            let held = &mut self.state.overlays[slot as usize];
            debug_assert_eq!(held.head, NONE);
            held.node = token.slot;
            held.root = account as u16;
            self.state.accounts[account].as_mut().unwrap().usage.inodes += 1;
            slot
        } else {
            existing
        };
        let mut pages = [TempPage::EMPTY; 2];
        let mut next = 0;
        let first = offset as usize / PAGE;
        let last = (offset as usize + count - 1) / PAGE;
        for logical in first..=last {
            if self.state.overlays[overlay as usize].pages[logical] == NONE {
                pages[next] = self.io_take_page(account as u16, logical);
                next += 1;
            }
        }
        Ok(DataWrite {
            token,
            generation: self.node(token)?.data_generation,
            overlay,
            private_overlay: existing == NONE,
            root: account as u16,
            pages,
            predecessor: NONE,
            predecessor_ready: false,
            offset,
            count,
            committed: false,
            canceled: false,
        })
    }

    pub(crate) fn step_data_write(&mut self, data: &mut DataWrite) -> Result<bool, u32> {
        if data.canceled {
            return Err(proto_fs::BAD_FD);
        }
        self.io_generation(data.token, data.generation)?;
        if let Some(page) = data
            .pages
            .iter_mut()
            .find(|page| page.physical != NONE && !page.ready)
        {
            self.io_initialize_page(data.token, page, NONE);
        }
        let ready = data
            .pages
            .iter()
            .all(|page| page.physical == NONE || page.ready);
        if ready && !data.predecessor_ready {
            if let Some(page) = data.pages.iter().find(|page| page.physical != NONE) {
                data.predecessor =
                    self.state.overlays[data.overlay as usize].predecessor(page.logical as usize);
            }
            data.predecessor_ready = true;
        }
        Ok(ready)
    }

    pub(crate) fn commit_data_write(
        &mut self,
        data: &mut DataWrite,
        bytes: &[u8],
        now: proto_fs::Timestamp,
    ) -> Result<(), u32> {
        if data.committed {
            return Ok(());
        }
        if data.canceled
            || !data.predecessor_ready
            || bytes.len() != data.count
            || data
                .pages
                .iter()
                .any(|page| page.physical != NONE && !page.ready)
        {
            return Err(proto_fs::INVALID_ARGUMENT);
        }
        self.io_generation(data.token, data.generation)?;
        self.io_preflight(data.token)?;
        let boot_length = self.node(data.token)?.boot_visible_length;
        let mut predecessor = data.predecessor;
        for page in &mut data.pages {
            if page.physical == NONE {
                continue;
            }
            let overlay = &mut self.state.overlays[data.overlay as usize];
            debug_assert_eq!(overlay.pages[page.logical as usize], NONE);
            overlay.mapped_count += 1;
            overlay.shadow_boot_sectors += boot_sectors(page.logical as usize, boot_length);
            self.link_page(
                data.overlay as usize,
                page.logical as usize,
                page.physical,
                predecessor,
            );
            predecessor = page.physical;
            *page = TempPage::EMPTY;
        }
        let mut done = 0;
        while done < bytes.len() {
            let at = data.offset as usize + done;
            let amount = (PAGE - at % PAGE).min(bytes.len() - done);
            let physical = self.state.overlays[data.overlay as usize].pages[at / PAGE] as usize;
            let start = physical * PAGE + at % PAGE;
            self.data[start..start + amount].copy_from_slice(&bytes[done..done + amount]);
            done += amount;
        }
        let node = &mut self.state.nodes[data.token.slot as usize];
        node.overlay = data.overlay;
        node.length = node.length.max(data.offset + data.count as u64);
        node.data_generation += 1;
        node.times[1] = now;
        node.times[2] = now;
        node.mode = posix_perm::mode_after_write(node.mode);
        data.private_overlay = false;
        data.committed = true;
        Ok(())
    }

    pub(crate) fn cancel_data_write(&mut self, data: &mut DataWrite) -> Result<bool, u32> {
        data.canceled = true;
        if let Some(page) = data.pages.iter_mut().find(|page| page.physical != NONE) {
            self.io_free_page(data.root, page);
            return Ok(false);
        }
        if data.private_overlay {
            let overlay = &mut self.state.overlays[data.overlay as usize];
            overlay.node = NONE;
            overlay.root = NONE;
            self.state.inode_free[self.state.inode_len] = data.overlay;
            self.state.inode_len += 1;
            self.uncharge(data.root as usize, |usage| &mut usage.inodes);
            data.private_overlay = false;
            return Ok(false);
        }
        Ok(true)
    }

    pub(crate) fn prepare_data_truncate(
        &mut self,
        token: Token,
        length: u64,
    ) -> Result<DataTruncate, u32> {
        self.io_preflight(token)?;
        let node = *self.node(token)?;
        let root = if node.overlay == NONE {
            NONE
        } else {
            self.state.overlays[node.overlay as usize].root
        };
        let mut tail = TempPage::EMPTY;
        if length < node.length && !length.is_multiple_of(PAGE as u64) && node.overlay != NONE {
            let logical = length as usize / PAGE;
            if self.state.overlays[node.overlay as usize].pages[logical] != NONE {
                let usage = self.live_usage(root as usize);
                if self.free_pages() == 0 || usage.pages == PAGE_SHARE {
                    return Err(NO_SPACE);
                }
                tail = self.io_take_page(root, logical);
            }
        }
        let scan = if length == 0 || length >= node.length || node.overlay == NONE {
            FILE_PAGES
        } else {
            0
        };
        Ok(DataTruncate {
            token,
            generation: node.data_generation,
            old_length: node.length,
            length,
            overlay: node.overlay,
            root,
            tail,
            scan,
            detached: 0,
            last_keep: NONE,
            first_retired: NONE,
            mapped_count: if length >= node.length && node.overlay != NONE {
                self.state.overlays[node.overlay as usize].mapped_count
            } else {
                0
            },
            shadow_boot_sectors: if length >= node.length && node.overlay != NONE {
                self.state.overlays[node.overlay as usize].shadow_boot_sectors
            } else {
                0
            },
            boot_visible_length: node.boot_visible_length.min(length),
            committed: false,
            canceled: false,
        })
    }

    pub(crate) fn step_data_truncate(&mut self, data: &mut DataTruncate) -> Result<bool, u32> {
        if data.canceled {
            return Err(proto_fs::BAD_FD);
        }
        self.io_generation(data.token, data.generation)?;
        if data.tail.physical != NONE && !data.tail.ready {
            let source =
                self.state.overlays[data.overlay as usize].pages[data.tail.logical as usize];
            self.io_initialize_page(data.token, &mut data.tail, source);
            let start = data.tail.physical as usize * PAGE + data.length as usize % PAGE;
            let end = (data.tail.physical as usize + 1) * PAGE;
            self.data[start..end].fill(0);
            return Ok(data.scan == FILE_PAGES);
        }
        let end = (data.scan + 64).min(FILE_PAGES);
        if data.scan < end {
            let first_removed = (data.length as usize).div_ceil(PAGE);
            for logical in data.scan..end {
                if self.state.overlays[data.overlay as usize].pages[logical] != NONE {
                    if logical >= first_removed || logical == data.tail.logical as usize {
                        data.detached += 1;
                        if data.first_retired == NONE {
                            data.first_retired =
                                self.state.overlays[data.overlay as usize].pages[logical];
                        }
                    } else {
                        data.last_keep = self.state.overlays[data.overlay as usize].pages[logical];
                    }
                    // A COW tail replaces the same logical mapping. Prospective counts
                    // are paid by this scan and validated by the captured data generation.
                    if logical < first_removed {
                        data.mapped_count += 1;
                        data.shadow_boot_sectors += boot_sectors(logical, data.boot_visible_length);
                    }
                }
            }
            data.scan = end;
        }
        Ok(data.scan == FILE_PAGES)
    }

    pub(crate) fn commit_data_truncate(
        &mut self,
        data: &mut DataTruncate,
        now: proto_fs::Timestamp,
    ) -> Result<(), u32> {
        if data.committed {
            return Ok(());
        }
        if data.canceled
            || data.scan != FILE_PAGES
            || (data.tail.physical != NONE && !data.tail.ready)
        {
            return Err(proto_fs::INVALID_ARGUMENT);
        }
        self.io_generation(data.token, data.generation)?;
        self.io_preflight(data.token)?;
        if data.length == 0 {
            self.truncate_zero(data.token, now)?;
            let node = &mut self.state.nodes[data.token.slot as usize];
            node.mode = posix_perm::mode_after_write(node.mode);
            data.committed = true;
            return Ok(());
        }
        if data.length < data.old_length && data.overlay != NONE {
            if data.detached != 0 && self.state.retired_len == PAGES {
                return Err(NO_SPACE);
            }
            let first_removed = (data.length as usize).div_ceil(PAGE);
            let overlay = &mut self.state.overlays[data.overlay as usize];
            let retired = data.first_retired;
            let mut final_last = data.last_keep;
            overlay.pages[first_removed..].fill(NONE);
            if data.tail.physical != NONE {
                let tail = data.tail.physical;
                overlay.pages[data.tail.logical as usize] = tail;
                self.state.page_logical[tail as usize] = data.tail.logical;
                self.state.page_next[tail as usize] = NONE;
                if data.last_keep == NONE {
                    overlay.head = tail;
                } else {
                    self.state.page_next[data.last_keep as usize] = tail;
                }
                final_last = tail;
                data.tail = TempPage::EMPTY;
            } else if data.last_keep == NONE {
                overlay.head = NONE;
            } else {
                self.state.page_next[data.last_keep as usize] = NONE;
            }
            if final_last == NONE {
                overlay.group_tail.fill(NONE);
            } else {
                let group = self.state.page_logical[final_last as usize] as usize / 64;
                overlay.group_tail[group] = final_last;
                overlay.group_tail[group + 1..].fill(NONE);
            }
            overlay.mapped_count = data.mapped_count;
            overlay.shadow_boot_sectors = data.shadow_boot_sectors;
            if retired != NONE {
                self.retire_chain(
                    RetiredPages {
                        head: retired,
                        count: data.detached as u16,
                    },
                    data.root,
                );
            }
        }
        let node = &mut self.state.nodes[data.token.slot as usize];
        node.length = data.length;
        node.boot_visible_length = data.boot_visible_length;
        node.data_generation += 1;
        node.times[1] = now;
        node.times[2] = now;
        node.mode = posix_perm::mode_after_write(node.mode);
        data.committed = true;
        Ok(())
    }

    pub(crate) fn cancel_data_truncate(&mut self, data: &mut DataTruncate) -> Result<bool, u32> {
        data.canceled = true;
        if data.tail.physical != NONE {
            self.io_free_page(data.root, &mut data.tail);
            return Ok(false);
        }
        Ok(true)
    }
}
impl<'a> Storage<'a> {
    pub fn new(
        state: &'a mut State,
        data: &'a mut [u8],
        tree: Option<Tree<'a>>,
        now: proto_fs::Timestamp,
    ) -> Self {
        assert_eq!(data.len(), PAGES * PAGE);
        for (i, free) in state.inode_free.iter_mut().enumerate() {
            *free = (INODES - i - 1) as u16;
        }
        for (i, free) in state.dentry_free.iter_mut().enumerate() {
            *free = (DENTRIES - i - 1) as u16;
        }
        for (i, free) in state.page_free.iter_mut().enumerate() {
            *free = (PAGES - i - 1) as u16;
        }
        let mut out = Self { state, data, tree };
        out.state.name_heads.fill(NONE);
        out.state.name_next.fill(NONE);
        out.state.name_prev.fill(NONE);
        out.state.child_next.fill(NONE);
        out.state.child_prev.fill(NONE);
        out.state.children.fill([NONE; 2]);
        out.state.layers.initialize();
        for (i, (kind, mode, links, length, parent)) in [
            (crate::DIR, 0o555, 4, 0, ROOT),
            (crate::DIR, 0o555, 2, 0, ROOT),
            (crate::DIR, 0o1777, 2, 0, ROOT),
            (
                crate::REG,
                0o444,
                1,
                crate::MOTD.len() as u64,
                Token {
                    slot: 1,
                    generation: 1,
                },
            ),
            (
                crate::REG,
                0o644,
                1,
                0,
                Token {
                    slot: 2,
                    generation: 1,
                },
            ),
        ]
        .into_iter()
        .enumerate()
        {
            out.state.nodes[i] = Node {
                generation: 1,
                kind,
                mode,
                links,
                length,
                boot_visible_length: length,
                parent,
                times: [now; 3],
                ..Node::EMPTY
            };
        }
        let mut named = 4;
        for (d, slot) in [1, 2, 3, 4].into_iter().enumerate() {
            out.state.originals[d] = Original {
                parent: out.state.nodes[slot].parent,
                node: Token {
                    slot: slot as u16,
                    generation: 1,
                },
                hidden: false,
                cookie: 3 + d as u64,
            };
        }
        if let Some(tree) = tree {
            // The files of the image have the time of its build, or the
            // time of the start when the table has none.
            let made = i64::try_from(tree.time())
                .ok()
                .filter(|&seconds| seconds > 0)
                .and_then(|seconds| proto_fs::Timestamp::new(seconds, 0).ok())
                .unwrap_or(now);
            let etc = tree.find("/etc");
            out.state.nodes[0].links += u32::from(tree.root_links()) - u32::from(etc.is_some());
            for n in 0..tree.len() {
                let entry = tree.entry(n);
                let slot = 5 + canonical(&tree, n) as usize;
                let parent = tree.parent(n).map_or(ROOT, |p| Token {
                    slot: if Some(p) == etc { 1 } else { 5 + p },
                    generation: 1,
                });
                if Some(n) == etc {
                    // Keep original indexing, but merge the boot directory into
                    // the genuine fixed inode instead of publishing a second name.
                    out.state.nodes[1].links += u32::from(tree.links(n)) - 2;
                    out.state.originals[4 + n as usize] = Original {
                        parent: ROOT,
                        node: Token {
                            slot: 1,
                            generation: 1,
                        },
                        hidden: true,
                        cookie: 3 + 4 + u64::from(n),
                    };
                    continue;
                }
                if out.state.nodes[slot].kind == 0 {
                    let file = crate::image_file(&tree, n);
                    let (kind, mode) = if entry.is_symlink() {
                        (SYMLINK, 0o777)
                    } else {
                        (file.kind(), entry.mode & 0o7777)
                    };
                    out.state.nodes[slot] = Node {
                        generation: 1,
                        kind,
                        mode,
                        uid: entry.uid,
                        gid: entry.gid,
                        links: u32::from(tree.links(n)),
                        parent,
                        length: if file.is_device() {
                            0
                        } else {
                            tree.data(n).len() as u64
                        },
                        boot_visible_length: tree.data(n).len() as u64,
                        times: [made; 3],
                        boot: canonical(&tree, n),
                        ..Node::EMPTY
                    };
                }
                out.state.originals[4 + n as usize] = Original {
                    parent,
                    node: Token {
                        slot: slot as u16,
                        generation: 1,
                    },
                    hidden: false,
                    cookie: 3 + 4 + u64::from(n),
                };
            }
            named += tree.len() as usize;
        }
        for i in 0..named {
            let original = out.state.originals[i];
            if original.hidden {
                continue;
            }
            let node = &mut out.state.nodes[original.node.slot as usize];
            if node.kind == crate::DIR {
                node.name_entry = i as u16;
            }
            out.publish(i);
        }
        // Canonical hard-link aliases occupy one initialized Node. Empty original
        // slots add no inode capacity. Boot capacity remains fixed after startup.
        for node in &out.state.nodes[..ORIGINALS] {
            if node.kind != 0 {
                out.state.boot_files += 1;
                out.state.boot_blocks += node.boot_visible_length.div_ceil(PAGE as u64);
            }
        }
        out
    }
    pub fn token(&self, slot: u16) -> Result<Token, u32> {
        let n = self.state.nodes.get(slot as usize).ok_or(NO_ENTRY)?;
        if !n.live() {
            return Err(NO_ENTRY);
        }
        Ok(Token {
            slot,
            generation: n.generation,
        })
    }
    pub fn node(&self, token: Token) -> Result<&Node, u32> {
        let n = self.state.nodes.get(token.slot as usize).ok_or(NO_ENTRY)?;
        if n.generation != token.generation || !n.live() {
            return Err(NO_ENTRY);
        }
        Ok(n)
    }
    /// The child of the root that `dir` is or lies below, None for the root itself or a chain that
    /// does not end at it.
    pub(crate) fn below_root(&self, dir: Token) -> Option<Token> {
        let mut at = dir;
        for _ in 0..NODES {
            if at == ROOT {
                return None;
            }
            let parent = self.node(at).ok()?.parent;
            if parent == ROOT {
                return Some(at);
            }
            at = parent;
        }
        None
    }

    /// Whether `token` is the child of the root named one of the pass-through names of the layered
    /// root (`proto_fs::names::PASS_THROUGH`).
    pub(crate) fn is_pass_through(&self, token: Token) -> bool {
        for name in proto_fs::names::PASS_THROUGH {
            let mut at = self.name_head(ROOT, name);
            while at != NONE {
                if let Some((found, node)) = self.entry(ROOT, at as usize)
                    && found == name
                {
                    if node == token {
                        return true;
                    }
                    break;
                }
                at = self.name_next(at);
            }
        }
        false
    }

    pub fn node_mut(&mut self, token: Token) -> Result<&mut Node, u32> {
        self.node(token)?;
        Ok(&mut self.state.nodes[token.slot as usize])
    }
    /// A change of the mode or owner of a directory raises its generation,
    /// which sends the walks that stand in it back to its search check.
    pub fn set_attributes(
        &mut self,
        token: Token,
        mode: u32,
        uid: u32,
        gid: u32,
    ) -> Result<(), u32> {
        let current = self.node(token)?;
        let (access_gen, epoch) = if current.kind == crate::DIR {
            match current.access_gen.checked_add(1) {
                Some(next) => (next, self.state.epoch),
                None => (0, self.state.epoch.checked_add(1).ok_or(NO_SPACE)?),
            }
        } else {
            (current.access_gen, self.state.epoch)
        };
        let node = &mut self.state.nodes[token.slot as usize];
        node.mode = mode;
        node.uid = uid;
        node.gid = gid;
        node.access_gen = access_gen;
        self.state.epoch = epoch;
        Ok(())
    }
    /// The count of the names changed in a directory, modulo 2^32.
    pub fn name_gen(&self, token: Token) -> Result<u32, u32> {
        Ok(self.node(token)?.name_gen)
    }
    /// The count of the changes of a bucket of names, modulo 2^32.
    pub(crate) fn stamp(&self, bucket: usize) -> u32 {
        self.state.bucket_stamps[bucket]
    }
    /// Either unchanged counter proves that this directory's name is unchanged.
    pub(crate) fn name_unchanged(
        &self,
        parent: Token,
        bucket: u16,
        stamp: u32,
        generation: u32,
    ) -> Result<bool, u32> {
        Ok(self.name_gen(parent)? == generation || self.stamp(bucket as usize) == stamp)
    }
    /// A retained chain cursor survives foreign edits if its row is still in the bucket.
    pub(crate) fn chain_cursor_valid(&self, entry: u16, bucket: u16) -> bool {
        if entry == NONE {
            return true;
        }
        if !self.published(entry as usize) {
            return false;
        }
        let (parent, name) = self.entry_key(entry as usize);
        name_bucket(parent, name) == bucket as usize
    }
    fn account(&mut self, key: Root) -> Result<usize, u32> {
        if let Some(i) = self
            .state
            .accounts
            .iter()
            .position(|a| a.is_some_and(|a| a.key == key))
        {
            return Ok(i);
        }
        let i = self
            .state
            .accounts
            .iter()
            .position(|a| {
                a.is_none_or(|a| a.usage == Usage::EMPTY && a.pending == 0 && a.lock_refs == 0)
            })
            .ok_or(NO_SPACE)?;
        self.state.accounts[i] = Some(Account {
            key,
            usage: Usage::EMPTY,
            pending: 0,
            lock_refs: 0,
            parked: 0,
        });
        Ok(i)
    }
    pub fn lock_anchor(&mut self, root: Root) -> Result<LockAnchor, u32> {
        let index = self.account(root)?;
        let account = self.state.accounts[index]
            .as_mut()
            .expect("allocated account");
        let next = account.lock_refs.checked_add(1).ok_or(NO_SPACE)?;
        account.lock_refs = next;
        Ok(LockAnchor {
            index: index as u16,
            key: root,
        })
    }
    /// Constant-time retention; no scan or preparation quota is involved.
    pub fn retain_lock_anchor(&mut self, anchor: &LockAnchor) -> Result<LockAnchor, u32> {
        let account = self
            .state
            .accounts
            .get_mut(anchor.index as usize)
            .and_then(Option::as_mut)
            .filter(|account| account.key == anchor.key && account.lock_refs != 0)
            .ok_or(proto_fs::INVALID_ARGUMENT)?;
        account.lock_refs = account.lock_refs.checked_add(1).ok_or(NO_SPACE)?;
        Ok(LockAnchor {
            index: anchor.index,
            key: anchor.key,
        })
    }
    pub fn release_lock_anchor(&mut self, anchor: LockAnchor) -> Result<(), u32> {
        let account = self
            .state
            .accounts
            .get_mut(anchor.index as usize)
            .and_then(Option::as_mut)
            .filter(|account| account.key == anchor.key && account.lock_refs != 0)
            .ok_or(proto_fs::INVALID_ARGUMENT)?;
        account.lock_refs -= 1;
        if account.lock_refs == 0 && account.pending == 0 && account.usage == Usage::EMPTY {
            self.state.accounts[anchor.index as usize] = None;
        }
        Ok(())
    }
    /// Locks share the paid page pool with file contents and path results.
    pub fn allocate_lock_page(&mut self, root: Root) -> Result<LockPage, u32> {
        let anchor = self.lock_anchor(root)?;
        let index = anchor.index() as usize;
        if self.free_pages() == 0
            || self.state.accounts[index].as_ref().unwrap().live_pages() >= PAGE_SHARE
        {
            self.release_lock_anchor(anchor)?;
            return Err(NO_SPACE);
        }
        let page = self.io_take_page(index as u16, 0);
        Ok(LockPage {
            physical: page.physical,
            anchor,
        })
    }
    /// Consumption prevents a second release and preserves account identity.
    pub fn release_lock_page(&mut self, page: LockPage) {
        let mut temporary = TempPage {
            physical: page.physical,
            logical: 0,
            ready: false,
        };
        self.io_free_page(page.anchor.index(), &mut temporary);
        self.release_lock_anchor(page.anchor)
            .expect("exact paid lock page");
    }
    /// Parks an emptied lock page for the maintenance to release: a push and two counts, the
    /// charge and the anchor stay where they are.
    ///
    /// The payer's account stays open until the turn releases the page, and the table of
    /// accounts has `ROOTS` places: with the table full, a new root is refused (`NO_SPACE`)
    /// until the turn that releases the last parked page of an account that holds nothing
    /// else. The window is bounded by the turns that empty the stack (16 pages a turn, and a
    /// turn at least every second one while locks or the audit wait).
    pub fn park_lock_page(&mut self, page: LockPage) {
        // The anchor goes with the entry: `release_parked_page` makes it again from the account,
        // whose count of references the parked page keeps.
        let LockPage { physical, anchor } = page;
        let payer = anchor.index();
        self.state.parked[self.state.parked_len] = ParkedPage { physical, payer };
        self.state.parked_len += 1;
        self.state.accounts[payer as usize]
            .as_mut()
            .expect("parked page keeps its account")
            .parked += 1;
    }
    /// One turn of the maintenance for the parked lock pages: releases up to `PARK_TURN` of
    /// them. The only caller is the turn of the service that is set aside for them, so that no
    /// step of a client pays for a page of another and `reclaim_step` keeps its pace for the
    /// queues of nodes. Tells whether it released a page.
    pub fn release_parked_turn(&mut self) -> bool {
        let count = PARK_TURN.min(self.state.parked_len);
        for _ in 0..count {
            self.release_parked_page();
        }
        count != 0
    }
    /// Test check of the page books: every physical page is in exactly one place (the free list,
    /// the retired FIFO, the parking stack, a file, or the lock page `live_locks` names), and
    /// every account is charged for exactly the pages it holds: its file pages, its live lock
    /// pages (`(physical, payer)` in `live_locks`) and its parked pages. Returns the charge in
    /// all the accounts.
    #[cfg(test)]
    pub(crate) fn assert_pages_exact(&self, live_locks: &[(u16, u16)]) -> usize {
        extern crate std;
        let mut place = std::vec![""; PAGES];
        let mut put = |page: u16, name: &'static str| {
            let slot = &mut place[page as usize];
            assert!(slot.is_empty(), "page {page} is in {slot} and in {name}");
            *slot = name;
        };
        for &page in &self.state.page_free[..self.state.page_len] {
            put(page, "the free list");
        }
        let mut retired = 0;
        for i in 0..self.state.retired_len {
            let entry = self.state.retired[(self.state.retired_head + i) % PAGES];
            let mut page = entry.head;
            for _ in 0..entry.count {
                put(page, "the retired FIFO");
                page = self.state.page_next[page as usize];
                retired += 1;
            }
        }
        assert_eq!(retired, self.state.retired_pages);
        let mut held = std::vec![0usize; ROOTS];
        let mut parked = std::vec![0usize; ROOTS];
        for entry in &self.state.parked[..self.state.parked_len] {
            put(entry.physical, "the parking stack");
            parked[entry.payer as usize] += 1;
            held[entry.payer as usize] += 1;
        }
        for overlay in self.state.overlays.iter().filter(|o| o.root != NONE) {
            for &page in overlay.pages.iter().filter(|&&p| p != NONE) {
                put(page, "a file");
                held[overlay.root as usize] += 1;
            }
        }
        for &(page, payer) in live_locks {
            put(page, "a live lock page");
            held[payer as usize] += 1;
        }
        let mut charged = 0;
        for (i, account) in self.state.accounts.iter().enumerate() {
            let usage_pages = account.map_or(0, |a| usize::from(a.usage.pages));
            assert_eq!(usage_pages, held[i], "the charge of account {i}");
            assert_eq!(
                account.map_or(0, |a| usize::from(a.parked)),
                parked[i],
                "the parked pages of account {i}"
            );
            charged += usage_pages;
        }
        // A page that is in no place has leaked.
        assert!(
            place.iter().all(|name| !name.is_empty()),
            "a page is in no place"
        );
        charged
    }
    /// Test view: the accounts that are open.
    #[cfg(test)]
    pub(crate) fn open_accounts(&self) -> usize {
        self.state.accounts.iter().flatten().count()
    }
    /// The lock pages that wait for the maintenance.
    pub fn parked_backlog(&self) -> usize {
        self.state.parked_len
    }
    /// Releases the page on top of the stack through the path of `release_lock_page`: the
    /// charge goes, the anchor goes, the page joins the free list. Once for each parked page.
    fn release_parked_page(&mut self) {
        self.state.parked_len -= 1;
        let ParkedPage { physical, payer } = self.state.parked[self.state.parked_len];
        let account = self.state.accounts[payer as usize]
            .as_mut()
            .expect("parked page keeps its account");
        account.parked -= 1;
        let anchor = LockAnchor {
            index: payer,
            key: account.key,
        };
        self.release_lock_page(LockPage { physical, anchor });
    }
    #[inline(always)]
    pub(crate) fn lock_page_words(&self, page: &LockPage, offset: usize) -> [u64; 5] {
        assert!(offset <= PAGE - 40);
        let start = page.physical as usize * PAGE + offset;
        lock_words(&self.data[start..start + 40])
    }
    pub(crate) fn lock_page_write(&mut self, page: &LockPage, offset: usize, bytes: &[u8]) {
        assert!(offset <= PAGE && bytes.len() <= PAGE - offset);
        let start = page.physical as usize * PAGE + offset;
        self.data[start..start + bytes.len()].copy_from_slice(bytes);
    }
    pub fn usage(&self, root: Root) -> Usage {
        self.state
            .accounts
            .iter()
            .flatten()
            .find(|a| a.key == root)
            .map_or(Usage::EMPTY, |a| Usage {
                pages: a.live_pages(),
                ..a.usage
            })
    }
    /// The usage of the account `index` as its quota counts it (parked pages left out).
    fn live_usage(&self, index: usize) -> Usage {
        let a = self.state.accounts[index]
            .as_ref()
            .expect("retained account");
        Usage {
            pages: a.live_pages(),
            ..a.usage
        }
    }
    pub fn available(&self) -> Usage {
        Usage {
            inodes: self.state.inode_len as u16,
            dentries: self.state.dentry_len as u16,
            pages: (self.state.page_len + self.state.parked_len) as u16,
            descriptions: 0,
        }
    }
    fn uncharge_pages(&mut self, root: usize, count: u16) {
        let a = self.state.accounts[root].as_mut().expect("charged account");
        a.usage.pages -= count;
        if a.usage == Usage::EMPTY && a.pending == 0 && a.lock_refs == 0 {
            self.state.accounts[root] = None;
        }
    }
    fn uncharge(&mut self, root: usize, field: fn(&mut Usage) -> &mut u16) {
        let a = self.state.accounts[root].as_mut().expect("charged account");
        *field(&mut a.usage) -= 1;
        if a.usage == Usage::EMPTY && a.pending == 0 && a.lock_refs == 0 {
            self.state.accounts[root] = None;
        }
    }
    pub fn charge_description(&mut self, root: Root) -> Result<(), u32> {
        let i = self.account(root)?;
        let a = self.state.accounts[i].as_mut().unwrap();
        if a.usage.descriptions == DESCRIPTION_SHARE {
            return Err(proto_fs::TOO_MANY_FILES_IN_SYSTEM);
        }
        a.usage.descriptions += 1;
        Ok(())
    }
    pub fn release_description(&mut self, root: Root) {
        if let Some(i) = self
            .state
            .accounts
            .iter()
            .position(|a| a.is_some_and(|a| a.key == root))
        {
            self.uncharge(i, |u| &mut u.descriptions);
        }
    }
    pub fn pin(&mut self, token: Token, kind: Pin) -> Result<(), u32> {
        let n = self.node_mut(token)?;
        n.pins[kind.index()] = n.pins[kind.index()].checked_add(1).ok_or(NO_SPACE)?;
        Ok(())
    }
    pub fn unpin(&mut self, token: Token, kind: Pin) -> Result<(), u32> {
        let n = self.node_mut(token)?;
        n.pins[kind.index()] = n.pins[kind.index()].checked_sub(1).ok_or(NO_ENTRY)?;
        self.collect(token);
        Ok(())
    }
    fn collect(&mut self, token: Token) {
        let n = &mut self.state.nodes[token.slot as usize];
        if n.links == 0
            && !n.retained()
            && n.boot != NONE
            && Self::is_layer_place(n.boot as usize)
            && token.slot == 5 + n.boot
        {
            // A file or directory of a layer that nothing holds any more.
            self.layer_collect(token);
            return;
        }
        if !n.retained() && n.overlay != NONE && !n.reclaim {
            n.reclaim = true;
            let tail = (self.state.reclaim_head + self.state.reclaim_len) % INODES;
            self.state.reclaim_queue[tail] = n.overlay;
            self.state.reclaim_len += 1;
        }
    }
    fn original_name(&self, i: usize) -> &[u8] {
        match i {
            0 => b"etc",
            1 => b"tmp",
            2 => b"motd",
            3 => b"probe",
            b if b - 4 >= ENTRIES_MAX => self.layer_name(b - 4),
            _ => {
                let path = self
                    .tree
                    .as_ref()
                    .unwrap()
                    .entry((i - 4) as u16)
                    .path
                    .as_bytes();
                &path[path.iter().rposition(|&b| b == b'/').unwrap() + 1..]
            }
        }
    }
    pub fn entry(&self, parent: Token, index: usize) -> Option<(&[u8], Token)> {
        if index < ORIGINAL_ENTRIES {
            let d = self.state.originals[index];
            return (!d.hidden && d.parent == parent).then(|| (self.original_name(index), d.node));
        }
        let d = self.state.dentries.get(index - ORIGINAL_ENTRIES)?;
        (d.len != 0 && !d.reserved && d.parent == parent)
            .then_some((&d.name[..d.len as usize], d.node))
    }
    fn next_directory_cookie(&mut self) -> Result<u64, u32> {
        let cookie = self.state.next_cookie;
        if cookie >= i64::MAX as u64 {
            return Err(NO_SPACE);
        }
        self.state.next_cookie = cookie + 1;
        Ok(cookie)
    }
    /// Stable positions belong to naming lifetimes and survive physical-row reuse.
    pub(crate) fn directory_entry(
        &self,
        parent: Token,
        index: usize,
    ) -> Option<(u64, &[u8], Token)> {
        let (name, token) = self.entry(parent, index)?;
        let cookie = if index < ORIGINAL_ENTRIES {
            self.state.originals[index].cookie
        } else {
            self.state.dentries[index - ORIGINAL_ENTRIES].cookie
        };
        Some((cookie, name, token))
    }
    pub fn entries(&self) -> usize {
        ORIGINAL_ENTRIES + DENTRIES
    }
    pub fn lookup(&self, parent: Token, name: &[u8]) -> Result<Token, u32> {
        self.find(parent, name)
            .map(|(_, token)| token)
            .ok_or(NO_ENTRY)
    }
    /// The entry that holds the published name, whole chain.
    pub(crate) fn find(&self, parent: Token, name: &[u8]) -> Option<(usize, Token)> {
        let mut i = self.name_head(parent, name);
        while i != NONE {
            if let Some((found, token)) = self.entry(parent, i as usize)
                && found == name
            {
                return Some((i as usize, token));
            }
            i = self.name_next(i);
        }
        None
    }
    /// The first entry of the chain of (parent, name), or NONE.
    pub(crate) fn name_head(&self, parent: Token, name: &[u8]) -> u16 {
        self.state.name_heads[name_bucket(parent, name)]
    }
    pub(crate) fn name_next(&self, entry: u16) -> u16 {
        self.state.name_next[entry as usize]
    }
    /// The parent and name of an entry that is or was published.
    fn entry_key(&self, index: usize) -> (Token, &[u8]) {
        if index < ORIGINAL_ENTRIES {
            (
                self.state.originals[index].parent,
                self.original_name(index),
            )
        } else {
            let d = &self.state.dentries[index - ORIGINAL_ENTRIES];
            (d.parent, &d.name[..d.len as usize])
        }
    }
    /// Preflight every name edit of a commit, including repeated parent/bucket edits.
    /// The list has at most three entries: source, victim, destination.
    pub(crate) fn name_change_room(
        &self,
        changes: &[Option<(Token, u16)>],
        moves: bool,
    ) -> Result<(), u32> {
        let mut wraps = u64::from(moves);
        for (i, change) in changes.iter().enumerate() {
            let Some((parent, bucket)) = *change else {
                continue;
            };
            let previous = &changes[..i];
            let names_before = previous
                .iter()
                .flatten()
                .filter(|(p, _)| *p == parent)
                .count() as u32;
            let bucket_before = previous
                .iter()
                .flatten()
                .filter(|(_, b)| *b == bucket)
                .count() as u32;
            wraps += u64::from(self.name_gen(parent)?.wrapping_add(names_before) == u32::MAX);
            wraps += u64::from(self.stamp(bucket as usize).wrapping_add(bucket_before) == u32::MAX);
        }
        self.state.epoch.checked_add(wraps).ok_or(NO_SPACE)?;
        Ok(())
    }
    /// Counter reuse invalidates every proof captured before the wrap.
    fn next_name_count(value: u32, epoch: &mut u64) -> u32 {
        match value.checked_add(1) {
            Some(next) => next,
            None => {
                *epoch = epoch.checked_add(1).expect("preflighted counter wrap");
                0
            }
        }
    }
    /// A name of `parent` came or left the bucket.
    fn touch_name(&mut self, parent: Token, bucket: usize) {
        let node = &mut self.state.nodes[parent.slot as usize];
        node.name_gen = Self::next_name_count(node.name_gen, &mut self.state.epoch);
        self.state.bucket_stamps[bucket] =
            Self::next_name_count(self.state.bucket_stamps[bucket], &mut self.state.epoch);
    }
    /// Puts a published entry at the head of its chain. Constant work.
    pub(crate) fn chain_insert(&mut self, index: usize) {
        let (parent, name) = self.entry_key(index);
        let bucket = self
            .layer_bucket(index)
            .unwrap_or_else(|| name_bucket(parent, name));
        self.touch_name(parent, bucket);
        let head = self.state.name_heads[bucket];
        self.state.name_next[index] = head;
        self.state.name_prev[index] = NONE;
        if head != NONE {
            self.state.name_prev[head as usize] = index as u16;
        }
        self.state.name_heads[bucket] = index as u16;
    }
    /// The cookie of an entry: the position it keeps in its directory.
    pub(crate) fn entry_cookie(&self, index: usize) -> u64 {
        #[cfg(test)]
        tests_support::COOKIE_LINKS.with(|count| count.set(count.get() + 1));
        if index < ORIGINAL_ENTRIES {
            self.state.originals[index].cookie
        } else {
            self.state.dentries[index - ORIGINAL_ENTRIES].cookie
        }
    }
    /// Appends a newly published name. Its cookie was allocated at commit.
    pub(crate) fn publish(&mut self, index: usize) {
        let parent = self.entry_key(index).0.slot as usize;
        self.publish_at(index, self.state.children[parent][1], NONE);
    }
    /// Inserts a replacement at the removed destination's exact position.
    pub(crate) fn publish_at(&mut self, index: usize, after: u16, next: u16) {
        self.chain_insert(index);
        let parent = self.entry_key(index).0.slot as usize;
        self.state.child_prev[index] = after;
        self.state.child_next[index] = next;
        if after == NONE {
            self.state.children[parent][0] = index as u16;
        } else {
            self.state.child_next[after as usize] = index as u16;
        }
        if next == NONE {
            self.state.children[parent][1] = index as u16;
        } else {
            self.state.child_prev[next as usize] = index as u16;
        }
        self.state.nodes[parent].names += 1;
    }
    /// The entry stops being a name; its parent and name are still the
    /// published ones.
    pub(crate) fn unpublish(&mut self, index: usize) {
        self.chain_remove(index);
        let parent = self.entry_key(index).0.slot as usize;
        let prev = self.state.child_prev[index];
        let next = self.state.child_next[index];
        if prev == NONE {
            self.state.children[parent][0] = next;
        } else {
            self.state.child_next[prev as usize] = next;
        }
        if next == NONE {
            self.state.children[parent][1] = prev;
        } else {
            self.state.child_prev[next as usize] = prev;
        }
        self.state.child_next[index] = NONE;
        self.state.child_prev[index] = NONE;
        self.state.nodes[parent].names -= 1;
        self.layer_name_left(Token {
            slot: parent as u16,
            generation: 0,
        });
    }
    /// The first name of the directory after `cookie`, and the one after
    /// the entry `hint` when that entry is the one the cookie belongs to.
    /// Without a hint the walk goes from the head of the list, or from the
    /// entry `scan` of an earlier call when that entry still stands before
    /// the cookie, and takes at most `LIST_PORTION` links: the entry it
    /// reached is the `scan` of the next call.
    pub(crate) fn child_after(&self, dir: Token, cookie: u64, hint: u16, scan: u16) -> Walk {
        let Some(children) = self.state.children.get(dir.slot as usize) else {
            return Walk::End;
        };
        let last = children[1];
        if last == NONE || self.entry_cookie(last as usize) <= cookie {
            return Walk::End;
        }
        if hint != NONE
            && (hint as usize) < self.entries()
            && self.published(hint as usize)
            && self.entry_key(hint as usize).0 == dir
            && self.entry_cookie(hint as usize) == cookie
        {
            return match self.state.child_next[hint as usize] {
                NONE => Walk::End,
                next => Walk::Found(next as usize),
            };
        }
        let mut at = children[0];
        if scan != NONE
            && (scan as usize) < self.entries()
            && self.published(scan as usize)
            && self.entry_key(scan as usize).0 == dir
            && self.entry_cookie(scan as usize) <= cookie
        {
            at = self.state.child_next[scan as usize];
        }
        let mut reached = scan;
        for _ in 0..LIST_PORTION {
            if at == NONE {
                return Walk::End;
            }
            if self.entry_cookie(at as usize) > cookie {
                return Walk::Found(at as usize);
            }
            reached = at;
            at = self.state.child_next[at as usize];
        }
        Walk::More(reached)
    }
    /// The entry after `index` in the list of its directory.
    pub(crate) fn child_next(&self, index: usize) -> Option<usize> {
        Some(self.state.child_next[index] as usize).filter(|&i| i != NONE as usize)
    }
    /// The first name of the directory, if it has one.
    pub(crate) fn first_child(&self, dir: Token) -> Option<usize> {
        let first = self.state.children.get(dir.slot as usize)?[0];
        (first != NONE).then_some(first as usize)
    }
    /// The cookie of the last name of the directory, 2 when it has none.
    pub(crate) fn last_cookie(&self, dir: Token) -> u64 {
        match self.state.children.get(dir.slot as usize).map(|c| c[1]) {
            Some(last) if last != NONE => self.entry_cookie(last as usize),
            _ => 2,
        }
    }
    /// The published name of an entry with its cookie and node.
    pub(crate) fn entry_record(&self, index: usize) -> Option<(u64, &[u8], Token)> {
        if index >= self.entries() || !self.published(index) {
            return None;
        }
        let name = self.entry_key(index).1;
        let node = if index < ORIGINAL_ENTRIES {
            self.state.originals[index].node
        } else {
            self.state.dentries[index - ORIGINAL_ENTRIES].node
        };
        Some((self.entry_cookie(index), name, node))
    }
    pub(crate) fn published(&self, index: usize) -> bool {
        if index < ORIGINAL_ENTRIES {
            !self.state.originals[index].hidden
        } else {
            let d = &self.state.dentries[index - ORIGINAL_ENTRIES];
            d.len != 0 && !d.reserved
        }
    }
    /// Takes an entry out of its chain; its parent and name are still the
    /// published ones. Constant work.
    pub(crate) fn chain_remove(&mut self, index: usize) {
        let (parent, name) = self.entry_key(index);
        let bucket = self
            .layer_bucket(index)
            .unwrap_or_else(|| name_bucket(parent, name));
        self.touch_name(parent, bucket);
        let prev = self.state.name_prev[index];
        let next = self.state.name_next[index];
        if prev == NONE {
            self.state.name_heads[bucket] = next;
        } else {
            self.state.name_next[prev as usize] = next;
        }
        if next != NONE {
            self.state.name_prev[next as usize] = prev;
        }
        self.state.name_next[index] = NONE;
        self.state.name_prev[index] = NONE;
    }
    pub fn resolve(&self, path: &[u8]) -> Result<Token, u32> {
        let mut token = ROOT;
        for name in path.split(|&b| b == b'/').filter(|n| !n.is_empty()) {
            if self.node(token)?.kind != crate::DIR {
                return Err(proto_fs::NOT_DIRECTORY);
            }
            token = match name {
                b"." => token,
                b".." => self.node(token)?.parent,
                _ => self.lookup(token, name)?,
            };
        }
        Ok(token)
    }
    fn overlay(&mut self, token: Token, root: Root) -> Result<usize, u32> {
        let n = self.node(token)?;
        if n.overlay != NONE {
            return Ok(n.overlay as usize);
        }
        let a = self.account(root)?;
        if self.state.inode_len == 0 || self.state.accounts[a].unwrap().usage.inodes == INODE_SHARE
        {
            return Err(NO_SPACE);
        }
        self.state.inode_len -= 1;
        let i = self.state.inode_free[self.state.inode_len] as usize;
        self.state.overlays[i].initialize(token.slot, a as u16);
        self.state.nodes[token.slot as usize].overlay = i as u16;
        self.state.accounts[a].as_mut().unwrap().usage.inodes += 1;
        Ok(i)
    }
    pub fn reserve(
        &mut self,
        root: Root,
        parent: Token,
        name: &[u8],
        attributes: (u32, u32, u32, u32),
    ) -> Result<Reservation, u32> {
        self.reserve_with_charge(root, parent, name, attributes, None)
    }
    /// Move an admitted job's charge into its reservation, without allocating another.
    /// The caller must validate the exact job, owner, and authority before this transfer.
    pub fn reserve_paid(
        &mut self,
        root: Root,
        parent: Token,
        name: &[u8],
        attributes: (u32, u32, u32, u32),
        charge: &mut u16,
    ) -> Result<Reservation, u32> {
        let paid = *charge;
        if !self
            .state
            .accounts
            .get(paid as usize)
            .and_then(Option::as_ref)
            .is_some_and(|a| a.key == root && a.pending != 0)
        {
            return Err(proto_fs::INVALID_ARGUMENT);
        }
        let reservation = self.reserve_with_charge(root, parent, name, attributes, Some(paid))?;
        *charge = NONE;
        Ok(reservation)
    }
    fn reserve_with_charge(
        &mut self,
        root: Root,
        parent: Token,
        name: &[u8],
        attributes: (u32, u32, u32, u32),
        paid: Option<u16>,
    ) -> Result<Reservation, u32> {
        let (kind, mode, uid, gid) = attributes;
        if name.is_empty()
            || name.len() > 255
            || name.contains(&0)
            || name.contains(&b'/')
            || name == b"."
            || name == b".."
        {
            return Err(proto_fs::INVALID_ARGUMENT);
        }
        if self.node(parent)?.kind != crate::DIR {
            return Err(proto_fs::NOT_DIRECTORY);
        }
        if self.node(parent)?.links == 0 {
            return Err(NO_ENTRY);
        }
        if self.lookup(parent, name).is_ok() {
            return Err(proto_fs::INVALID_ARGUMENT);
        }
        if ![crate::DIR, crate::REG, FIFO, SYMLINK, SOCK].contains(&kind) {
            return Err(proto_fs::INVALID_ARGUMENT);
        }
        let a = self.account(root)?;
        let usage = self.state.accounts[a].unwrap().usage;
        let place = self
            .state
            .pending
            .iter()
            .position(Option::is_none)
            .ok_or(proto_fs::TOO_MANY_OPEN_FILES)?;
        if paid.is_none()
            && (self.state.preparation_used as usize == PREPARATIONS
                || self.state.accounts[a].unwrap().pending == PREPARATION_SHARE)
        {
            return Err(proto_fs::TOO_MANY_OPEN_FILES);
        }
        if self.node(parent)?.pins[Pin::Pending.index()] == u16::MAX {
            return Err(NO_SPACE);
        }
        if self.state.inode_len == 0
            || self.state.dentry_len == 0
            || usage.inodes == INODE_SHARE
            || usage.dentries == DENTRY_SHARE
        {
            return Err(NO_SPACE);
        }
        let i = self.state.inode_free[self.state.inode_len - 1] as usize;
        let generation = self.state.generations[i].checked_add(1).ok_or(NO_SPACE)?;
        let token = Token {
            slot: (ORIGINALS + i) as u16,
            generation,
        };
        self.state.inode_len -= 1;
        self.state.dentry_len -= 1;
        let d = self.state.dentry_free[self.state.dentry_len] as usize;
        self.state.generations[i] = generation;
        self.state.overlays[i].initialize(token.slot, a as u16);
        self.state.nodes[token.slot as usize] = Node {
            generation,
            kind,
            mode,
            uid,
            gid,
            parent,
            overlay: i as u16,
            pins: [0, 0, 0, 1, 0, 0],
            ..Node::EMPTY
        };
        let entry = &mut self.state.dentries[d];
        *entry = Dentry {
            parent,
            node: token,
            len: name.len() as u8,
            root: a as u16,
            reserved: true,
            ..Dentry::EMPTY
        };
        entry.name[..name.len()].copy_from_slice(name);
        let usage = &mut self.state.accounts[a].as_mut().unwrap().usage;
        usage.inodes += 1;
        usage.dentries += 1;
        self.pin(parent, Pin::Pending)?;
        let reservation = Reservation {
            token,
            dentry: d as u16,
            epoch: self.state.epoch,
            bucket: name_bucket(parent, name) as u16,
            stamp: self.stamp(name_bucket(parent, name)),
            name_gen: self.name_gen(parent)?,
            place: place as u16,
            root: a as u16,
        };
        self.state.pending[place] = Some(reservation);
        if paid.is_none() {
            self.state.accounts[a].as_mut().unwrap().pending += 1;
            self.state.preparation_used += 1;
        }
        Ok(reservation)
    }
    /// Only a live, exact unpublished reservation grants a creation's initial access.
    pub fn reserved_token(&self, r: Reservation, root: Root) -> Result<Token, u32> {
        if self.state.pending.get(r.place as usize).copied().flatten() != Some(r)
            || !self
                .state
                .accounts
                .get(r.root as usize)
                .and_then(Option::as_ref)
                .is_some_and(|account| account.key == root)
        {
            return Err(proto_fs::PERMISSION);
        }
        let parent = self.state.dentries[r.dentry as usize].parent;
        if r.epoch != self.state.epoch
            || !self.name_unchanged(parent, r.bucket, r.stamp, r.name_gen)?
        {
            return Err(proto_fs::STALE_PROOF);
        }
        Ok(r.token)
    }
    /// Match the reserved namespace edge before the admitted creation is published.
    pub fn reserved_edge(
        &self,
        r: Reservation,
        root: Root,
        parent: Token,
        leaf: &[u8],
    ) -> Result<(), u32> {
        self.reserved_token(r, root)?;
        let d = &self.state.dentries[r.dentry as usize];
        if !d.reserved
            || d.node != r.token
            || d.parent != parent
            || &d.name[..d.len as usize] != leaf
        {
            return Err(proto_fs::STALE_PROOF);
        }
        Ok(())
    }
    pub fn commit(&mut self, reservation: Reservation) -> Result<Token, u32> {
        let token = self.commit_keep_charge(reservation)?;
        self.release_preparation(reservation.root);
        Ok(token)
    }
    /// Publish once, retaining the paid charge for the completed operation journal.
    pub fn commit_keep_charge(&mut self, reservation: Reservation) -> Result<Token, u32> {
        if self
            .state
            .pending
            .get(reservation.place as usize)
            .copied()
            .flatten()
            != Some(reservation)
        {
            return Err(proto_fs::INVALID_ARGUMENT);
        }
        let d = self.state.dentries[reservation.dentry as usize];
        if !d.reserved
            || d.node != reservation.token
            || reservation.epoch != self.state.epoch
            || !self.name_unchanged(
                d.parent,
                reservation.bucket,
                reservation.stamp,
                reservation.name_gen,
            )?
        {
            return Err(proto_fs::INVALID_ARGUMENT);
        }
        let directory = self.node(reservation.token)?.kind == crate::DIR;
        let parent = self.node(d.parent)?;
        if parent.links == 0 {
            return Err(NO_ENTRY);
        }
        let parent_links = if directory {
            parent
                .links
                .checked_add(1)
                .ok_or(namespace::TOO_MANY_LINKS)?
        } else {
            parent.links
        };
        self.name_change_room(&[Some((d.parent, reservation.bucket))], false)?;
        let cookie = self.next_directory_cookie()?;
        self.state.dentries[reservation.dentry as usize].cookie = cookie;
        self.state.dentries[reservation.dentry as usize].reserved = false;
        let entry = ORIGINAL_ENTRIES + reservation.dentry as usize;
        self.publish(entry);
        let n = &mut self.state.nodes[reservation.token.slot as usize];
        n.pins[Pin::Pending.index()] -= 1;
        n.links = if n.kind == crate::DIR { 2 } else { 1 };
        if n.kind == crate::DIR {
            n.name_entry = entry as u16;
            self.state.nodes[d.parent.slot as usize].links = parent_links;
        }
        self.unpin(d.parent, Pin::Pending)?;
        self.state.pending[reservation.place as usize] = None;
        Ok(reservation.token)
    }
    pub fn cancel(&mut self, r: Reservation) -> Result<(), u32> {
        self.cancel_keep_charge(r)?;
        self.release_preparation(r.root);
        Ok(())
    }
    /// Roll back an unpublished reserve while keeping the exact job's paid admission.
    pub fn cancel_keep_charge(&mut self, r: Reservation) -> Result<(), u32> {
        if self.state.pending.get(r.place as usize).copied().flatten() != Some(r) {
            return Err(NO_ENTRY);
        }
        let d = self.state.dentries[r.dentry as usize];
        if !d.reserved || d.node != r.token {
            return Err(NO_ENTRY);
        }
        self.drop_dentry(r.dentry as usize);
        self.unpin(d.parent, Pin::Pending)?;
        self.unpin(r.token, Pin::Pending)?;
        self.state.pending[r.place as usize] = None;
        Ok(())
    }

    #[cfg(feature = "auth-probe")]
    pub fn preparations_for_root(&self, root: Root) -> u16 {
        self.state
            .accounts
            .iter()
            .flatten()
            .find(|a| a.key == root)
            .map_or(0, |a| a.pending)
    }
    pub fn preparations_used(&self) -> u16 {
        self.state.preparation_used
    }
    pub fn charge_preparation(&mut self, root: Root) -> Result<u16, u32> {
        if self.state.preparation_used as usize == PREPARATIONS {
            return Err(proto_fs::TOO_MANY_OPEN_FILES);
        }
        let a = self.account(root)?;
        if self.state.accounts[a].unwrap().pending == PREPARATION_SHARE {
            return Err(proto_fs::TOO_MANY_OPEN_FILES);
        }
        self.state.accounts[a].as_mut().unwrap().pending += 1;
        self.state.preparation_used += 1;
        Ok(a as u16)
    }
    /// Move the one existing charge after authenticating its actual expenditure root.
    pub fn reassign_preparation(&mut self, old: u16, root: Root) -> Result<u16, u32> {
        if self.state.accounts[old as usize].unwrap().key == root {
            return Ok(old);
        }
        let new = self.account(root)?;
        if self.state.accounts[new].unwrap().pending == PREPARATION_SHARE {
            return Err(proto_fs::TOO_MANY_OPEN_FILES);
        }
        self.state.accounts[new].as_mut().unwrap().pending += 1;
        self.release_preparation(old);
        self.state.preparation_used += 1;
        Ok(new as u16)
    }
    pub fn release_preparation(&mut self, root: u16) {
        let a = self.state.accounts[root as usize]
            .as_mut()
            .expect("paid preparation");
        a.pending -= 1;
        self.state.preparation_used -= 1;
        if a.pending == 0 && a.usage == Usage::EMPTY && a.lock_refs == 0 {
            self.state.accounts[root as usize] = None;
        }
    }

    fn drop_dentry(&mut self, i: usize) {
        let d = self.state.dentries[i];
        if d.len != 0 && !d.reserved {
            self.unpublish(ORIGINAL_ENTRIES + i);
        }
        let root = d.root as usize;
        self.state.dentries[i] = Dentry::EMPTY;
        self.state.dentry_free[self.state.dentry_len] = i as u16;
        self.state.dentry_len += 1;
        self.uncharge(root, |u| &mut u.dentries);
    }
    /// Trusted model adapter using the common paid namespace journal.
    pub fn unlink(&mut self, parent: Token, name: &[u8], root: Root) -> Result<Token, u32> {
        namespace::model_unlink(self, parent, name, root)
    }
    /// Trusted token-source model adapter using the common paid namespace journal.
    pub fn link(
        &mut self,
        root: Root,
        parent: Token,
        name: &[u8],
        token: Token,
    ) -> Result<(), u32> {
        namespace::model_link(self, root, parent, name, token)
    }

    pub fn boot_bytes(&self, token: Token) -> &'a [u8] {
        let n = &self.state.nodes[token.slot as usize];
        let bytes = if token.slot == 3 {
            crate::MOTD
        } else if n.boot != NONE && (n.kind == crate::REG || n.kind == SYMLINK) {
            if n.boot as usize >= ENTRIES_MAX {
                self.layer_data(n.boot as usize)
            } else {
                self.tree.as_ref().unwrap().data(n.boot)
            }
        } else {
            &[]
        };
        &bytes[..bytes.len().min(n.boot_visible_length as usize)]
    }
    pub fn read(&self, token: Token, offset: u64, out: &mut [u8]) -> Result<usize, u32> {
        let n = self.node(token)?;
        if n.kind == FIFO {
            return Err(proto_fs::INVALID_ARGUMENT);
        }
        let count = out.len().min(n.length.saturating_sub(offset) as usize);
        let boot = self.boot_bytes(token);
        if n.overlay == NONE && offset <= boot.len() as u64 && count <= boot.len() - offset as usize
        {
            copy_bytes(
                &boot[offset as usize..offset as usize + count],
                &mut out[..count],
            );
            return Ok(count);
        }
        let mut copied = 0;
        while copied < count {
            let at = offset as usize + copied;
            let amount = (PAGE - at % PAGE).min(count - copied);
            let p = if n.overlay == NONE {
                NONE
            } else {
                self.state.overlays[n.overlay as usize].pages[at / PAGE]
            };
            let chunk = &mut out[copied..copied + amount];
            if p == NONE {
                let available = boot.len().saturating_sub(at).min(amount);
                copy_bytes(
                    &boot[at.min(boot.len())..at.min(boot.len()) + available],
                    &mut chunk[..available],
                );
                chunk[available..].fill(0);
            } else {
                let start = p as usize * PAGE + at % PAGE;
                copy_bytes(&self.data[start..start + amount], chunk);
            }
            copied += amount;
        }
        Ok(count)
    }
    pub fn write(
        &mut self,
        token: Token,
        root: Root,
        offset: usize,
        bytes: &[u8],
    ) -> Result<usize, u32> {
        if self.node(token)?.kind == FIFO {
            return Err(proto_fs::INVALID_ARGUMENT);
        }
        let end = offset
            .checked_add(bytes.len())
            .filter(|&n| n <= FILE_PAGES * PAGE)
            .ok_or(NO_SPACE)?;
        if bytes.is_empty() {
            return Ok(0);
        }
        let data_generation = self
            .node(token)?
            .data_generation
            .checked_add(1)
            .ok_or(NO_SPACE)?;
        let first = offset / PAGE;
        let last = (end - 1) / PAGE;
        let existing = self.node(token)?.overlay;
        // A refused first write must leave the boot inode and its quota unchanged.
        let (a, need) = if existing == NONE {
            (self.account(root)?, last - first + 1)
        } else {
            let overlay = &self.state.overlays[existing as usize];
            (
                overlay.root as usize,
                (first..=last).filter(|&p| overlay.pages[p] == NONE).count(),
            )
        };
        self.reclaim_short(a, need);
        if need > self.free_pages()
            || self.state.accounts[a].unwrap().live_pages() as usize + need > PAGE_SHARE as usize
        {
            return Err(NO_SPACE);
        }
        let i = self.overlay(token, root)?;
        for p in first..=last {
            if self.state.overlays[i].pages[p] != NONE {
                continue;
            }
            self.ready_page();
            self.state.page_len -= 1;
            let page = self.state.page_free[self.state.page_len];
            let start = p * PAGE;
            let boot = self.boot_bytes(token);
            let amount = boot.len().saturating_sub(start).min(PAGE);
            let data = &mut self.data[page as usize * PAGE..(page as usize + 1) * PAGE];
            data[..amount]
                .copy_from_slice(&boot[start.min(boot.len())..start.min(boot.len()) + amount]);
            data[amount..].fill(0);
            // Publish the page only after its boot prefix and zero tail are initialized.
            let overlay = &mut self.state.overlays[i];
            overlay.mapped_count += 1;
            overlay.shadow_boot_sectors +=
                boot_sectors(p, self.state.nodes[token.slot as usize].boot_visible_length);
            let predecessor = overlay.predecessor(p);
            self.link_page(i, p, page, predecessor);
            self.state.accounts[a].as_mut().unwrap().usage.pages += 1;
        }
        let mut copied = 0;
        while copied < bytes.len() {
            let at = offset + copied;
            let within = at % PAGE;
            let amount = (PAGE - within).min(bytes.len() - copied);
            let page = self.state.overlays[i].pages[at / PAGE];
            let start = page as usize * PAGE + within;
            self.data[start..start + amount].copy_from_slice(&bytes[copied..copied + amount]);
            copied += amount;
        }
        self.state.nodes[token.slot as usize].length =
            self.state.nodes[token.slot as usize].length.max(end as u64);
        self.state.nodes[token.slot as usize].data_generation = data_generation;
        let node = &mut self.state.nodes[token.slot as usize];
        node.mode = posix_perm::mode_after_write(node.mode);
        Ok(bytes.len())
    }
    /// All fallible preflight precedes the single detachment of a live file's data.
    /// The admitted caller owns the Open/Truncate journal and exact authority proof.
    pub fn truncate_zero(&mut self, token: Token, now: proto_fs::Timestamp) -> Result<(), u32> {
        let node = self.node(token)?;
        if node.kind != crate::REG {
            return Err(proto_fs::INVALID_ARGUMENT);
        }
        let data_generation = node.data_generation.checked_add(1).ok_or(NO_SPACE)?;
        let overlay = node.overlay;
        let (chain, root) = if overlay == NONE {
            (RetiredPages::EMPTY, NONE)
        } else {
            let held = &self.state.overlays[overlay as usize];
            (
                RetiredPages {
                    head: held.head,
                    count: held.mapped_count,
                },
                held.root,
            )
        };
        // Every existing nonempty chain owns a page. A nonempty live chain therefore
        // has a guaranteed credit before any of its pages can enter the retired FIFO.
        if chain.head != NONE && self.state.retired_len == PAGES {
            return Err(NO_SPACE);
        }
        if chain.head != NONE {
            self.retire_chain(chain, root);
        }
        if overlay != NONE {
            self.state.overlays[overlay as usize].pages.fill(NONE);
            self.state.overlays[overlay as usize].group_tail.fill(NONE);
            self.state.overlays[overlay as usize].head = NONE;
            self.state.overlays[overlay as usize].mapped_count = 0;
            self.state.overlays[overlay as usize].shadow_boot_sectors = 0;
        }
        let node = &mut self.state.nodes[token.slot as usize];
        node.length = 0;
        node.boot_visible_length = 0;
        node.data_generation = data_generation;
        node.times[1] = now;
        node.times[2] = now;
        Ok(())
    }
    /// One page or inode slot per call, alternating two independently paid queues.
    /// The nodes that wait for reclamation.
    pub fn reclaim_backlog(&self) -> usize {
        self.state.reclaim_len
    }
    /// A request of the account `a` that may take `need` pages, and finds too few free or too
    /// many still charged, reclaims the removed files itself. The maintenance gives them back in
    /// portions, and a write right after a removal does not wait for it.
    fn reclaim_short(&mut self, a: usize, need: usize) {
        while self.state.reclaim_len != 0
            && (self.free_pages() < need
                || self.live_usage(a).pages as usize + need > PAGE_SHARE as usize)
        {
            if !self.reclaim_inode_step() {
                break;
            }
        }
    }
    /// Whether pages or nodes of removed and truncated files wait for [`Self::reclaim_step`].
    pub fn reclaim_waits(&self) -> bool {
        self.state.reclaim_len != 0 || self.state.retired_len != 0
    }
    pub fn reclaim_step(&mut self) -> bool {
        if self.state.retired_len != 0 && (self.state.reclaim_len == 0 || self.state.retired_turn) {
            self.state.retired_turn = false;
            self.reclaim_retired_page();
            return true;
        }
        if self.reclaim_inode_step() {
            self.state.retired_turn = true;
            return true;
        }
        false
    }
    /// Puts a detached chain of `chain.count` pages of the account `root` on the FIFO and gives
    /// back the charge of all of them now, in one step: the account owes nothing for pages
    /// that wait for the maintenance, and the pages are free once the maintenance moves them.
    fn retire_chain(&mut self, chain: RetiredPages, root: u16) {
        let tail = (self.state.retired_head + self.state.retired_len) % PAGES;
        self.state.retired[tail] = chain;
        self.state.retired_len += 1;
        self.state.retired_pages += usize::from(chain.count);
        self.uncharge_pages(root as usize, chain.count);
    }
    fn reclaim_retired_page(&mut self) {
        let entry = &mut self.state.retired[self.state.retired_head];
        let page = entry.head;
        entry.head = self.state.page_next[page as usize];
        entry.count -= 1;
        if entry.head == NONE {
            debug_assert_eq!(entry.count, 0);
            *entry = RetiredPages::EMPTY;
            self.state.retired_head = (self.state.retired_head + 1) % PAGES;
            self.state.retired_len -= 1;
        }
        self.state.retired_pages -= 1;
        self.state.page_free[self.state.page_len] = page;
        self.state.page_len += 1;
    }
    /// The inode queue keeps its original guaranteed credit for every live overlay.
    fn reclaim_inode_step(&mut self) -> bool {
        if self.state.reclaim_len == 0 {
            return false;
        }
        let i = self.state.reclaim_queue[self.state.reclaim_head] as usize;
        let (head, owner, root) = {
            let overlay = &self.state.overlays[i];
            (overlay.head, overlay.node, overlay.root)
        };
        if head != NONE {
            let page = head;
            let p = self.state.page_logical[page as usize] as usize;
            self.state.overlays[i].head = self.state.page_next[page as usize];
            self.state.overlays[i].pages[p] = NONE;
            if self.state.overlays[i].group_tail[p / 64] == page {
                self.state.overlays[i].group_tail[p / 64] = NONE;
            }
            self.state.overlays[i].mapped_count -= 1;
            self.state.overlays[i].shadow_boot_sectors -=
                boot_sectors(p, self.state.nodes[owner as usize].boot_visible_length);
            self.state.page_free[self.state.page_len] = page;
            self.state.page_len += 1;
            self.uncharge(root as usize, |u| &mut u.pages);
        } else {
            let node = self.state.nodes[owner as usize];
            self.state.nodes[owner as usize] = Node {
                generation: node.generation,
                ..Node::EMPTY
            };
            // The page steps left the rest as a free slot has it: no page, no
            // group tail, no count. Writing the two owner fields is all that
            // remains, where the whole record is 4 KiB of work.
            debug_assert!(
                self.state.overlays[i].pages.iter().all(|&p| p == NONE)
                    && self.state.overlays[i].group_tail.iter().all(|&t| t == NONE)
                    && self.state.overlays[i].mapped_count == 0
                    && self.state.overlays[i].shadow_boot_sectors == 0
            );
            self.state.overlays[i].node = NONE;
            self.state.overlays[i].root = NONE;
            self.state.inode_free[self.state.inode_len] = i as u16;
            self.state.inode_len += 1;
            self.uncharge(root as usize, |u| &mut u.inodes);
            self.state.reclaim_head = (self.state.reclaim_head + 1) % INODES;
            self.state.reclaim_len -= 1;
            if node.orphan_parent {
                self.unpin(node.parent, Pin::Parent)
                    .expect("exact orphan parent pin");
            }
        }
        true
    }
    /// Read-only capacity observation never allocates an expenditure account.
    pub fn filesystem_information(&self, root: Root) -> FileSystemInfo {
        let usage = self.usage(root);
        let free_blocks = (self.state.page_len + self.state.parked_len) as u64;
        let free_files = self.state.inode_len as u64;
        FileSystemInfo {
            block_size: PAGE as u64,
            fragment_size: PAGE as u64,
            blocks: self.state.boot_blocks + PAGES as u64,
            free_blocks,
            available_blocks: free_blocks.min(u64::from(PAGE_SHARE.saturating_sub(usage.pages))),
            files: self.state.boot_files + INODES as u64,
            free_files,
            available_files: free_files.min(u64::from(INODE_SHARE.saturating_sub(usage.inodes))),
            filesystem_id: 1,
            flags: 0,
            name_max: 255,
        }
    }

    /// Every free overlay slot is as `Overlay::EMPTY` has it: the cancel of a
    /// reserved overlay relies on it.
    #[cfg(test)]
    pub(crate) fn free_overlays_are_empty(&self) -> bool {
        self.state.inode_free[..self.state.inode_len]
            .iter()
            .all(|&slot| {
                let overlay = &self.state.overlays[slot as usize];
                overlay.node == NONE
                    && overlay.root == NONE
                    && overlay.head == NONE
                    && overlay.mapped_count == 0
                    && overlay.shadow_boot_sectors == 0
                    && overlay.pages.iter().all(|&page| page == NONE)
                    && overlay.group_tail.iter().all(|&tail| tail == NONE)
            })
    }

    /// Live backing in 512-byte units; sparse holes and retired pages are excluded.
    pub fn blocks(&self, token: Token) -> u64 {
        let node = &self.state.nodes[token.slot as usize];
        let boot = node.boot_visible_length.div_ceil(512);
        if node.overlay == NONE {
            return boot;
        }
        let overlay = &self.state.overlays[node.overlay as usize];
        boot - u64::from(overlay.shadow_boot_sectors) + 8 * u64::from(overlay.mapped_count)
    }
}

impl Storage<'_> {
    pub(crate) fn cwd_result_preflight(&self, root: u16, count: usize) -> Result<(), u32> {
        let a = self.state.accounts[root as usize]
            .as_ref()
            .expect("paid result root");
        if count > crate::cwd::getcwd::MAX_PAGES
            || count > self.free_pages()
            || count > usize::from(PAGE_SHARE - a.live_pages())
        {
            return Err(crate::cwd::getcwd::NO_MEMORY);
        }
        Ok(())
    }
    pub(crate) fn cwd_result_allocate(
        &mut self,
        pages: &mut crate::cwd::getcwd::ResultPages,
    ) -> Result<(), u32> {
        self.cwd_result_preflight(pages.root, 1)?;
        if pages.count as usize == crate::cwd::getcwd::MAX_PAGES {
            return Err(crate::cwd::getcwd::NO_MEMORY);
        }
        let page = self.io_take_page(pages.root, 0);
        self.data[page.physical as usize * PAGE..(page.physical as usize + 1) * PAGE].fill(0);
        self.state.page_next[page.physical as usize] = pages.head;
        pages.head = page.physical;
        pages.first = PAGE as u16;
        pages.count += 1;
        Ok(())
    }
    pub(crate) fn cwd_result_prepend(
        &mut self,
        pages: &mut crate::cwd::getcwd::ResultPages,
        bytes: &[u8],
    ) {
        assert!(bytes.len() <= pages.first as usize);
        pages.first -= bytes.len() as u16;
        let at = pages.head as usize * PAGE + pages.first as usize;
        self.data[at..at + bytes.len()].copy_from_slice(bytes);
        pages.length += bytes.len() as u32;
    }
    pub(crate) fn cwd_result_next(&self, page: u16) -> u16 {
        self.state.page_next[page as usize]
    }
    pub(crate) fn cwd_result_read(&self, page: u16, offset: usize, out: &mut [u8]) {
        let first = (PAGE - offset).min(out.len());
        let at = page as usize * PAGE + offset;
        out[..first].copy_from_slice(&self.data[at..at + first]);
        if first < out.len() {
            let remaining = out.len() - first;
            let next = self.state.page_next[page as usize] as usize * PAGE;
            out[first..].copy_from_slice(&self.data[next..next + remaining]);
        }
    }
    pub(crate) fn cwd_result_free(&mut self, pages: &mut crate::cwd::getcwd::ResultPages) {
        let page = pages.head;
        pages.head = self.state.page_next[page as usize];
        self.state.page_next[page as usize] = NONE;
        self.state.page_free[self.state.page_len] = page;
        self.state.page_len += 1;
        self.uncharge(pages.root as usize, |u| &mut u.pages);
        pages.count -= 1;
        if pages.head == NONE {
            pages.first = 0;
            pages.length = 0;
        }
    }
}

#[cfg(test)]
mod directory_cookie_tests {
    use super::*;
    const EXPENSE: Root = Root {
        id: 11,
        generation: 7,
    };
    #[test]
    fn terminal_cookie_preserves_existing_dynamic_and_same_inode_rename() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let r = ram
            .storage
            .reserve(EXPENSE, ROOT, b"a", (crate::REG, 0o644, 0, 0))
            .unwrap();
        let token = ram.storage.commit(r).unwrap();
        ram.storage.link(EXPENSE, ROOT, b"b", token).unwrap();
        let cookie = ram
            .storage
            .state
            .dentries
            .iter()
            .find(|d| d.len != 0 && &d.name[..d.len as usize] == b"a")
            .unwrap()
            .cookie;
        ram.storage.state.next_cookie = i64::MAX as u64;
        let epoch = ram.storage.state.epoch;
        let times = ram.storage.node(token).unwrap().times;
        crate::directory_tests::rename(&mut ram, b"/a", b"/b");
        assert_eq!(ram.storage.state.epoch, epoch);
        assert_eq!(ram.storage.node(token).unwrap().times, times);
        crate::directory_tests::rename(&mut ram, b"/a", b"/c");
        assert_eq!(ram.storage.lookup(ROOT, b"c"), Ok(token));
        let current = ram
            .storage
            .state
            .dentries
            .iter()
            .find(|d| d.len != 0 && &d.name[..d.len as usize] == b"c")
            .unwrap()
            .cookie;
        assert_eq!(current, cookie);
        assert_eq!(ram.storage.state.next_cookie, i64::MAX as u64);
        assert_eq!(ram.storage.link(EXPENSE, ROOT, b"d", token), Err(NO_SPACE));
        assert_eq!(ram.storage.node(token).unwrap().links, 2);
        ram.storage.unlink(ROOT, b"c", EXPENSE).unwrap();
        ram.storage.unlink(ROOT, b"b", EXPENSE).unwrap();
        while ram.storage.reclaim_step() {}
        assert_eq!(ram.storage.usage(EXPENSE), Usage::EMPTY);
    }
    #[test]
    fn cookie_max_last_issued_reservation_cleanup_needs_no_new_cookie() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        ram.storage.state.next_cookie = i64::MAX as u64 - 1;
        let reserved = ram
            .storage
            .reserve(EXPENSE, ROOT, b"last", (crate::REG, 0o644, 0, 0))
            .unwrap();
        assert_eq!(
            ram.storage.state.dentries[reserved.dentry as usize].cookie,
            0
        );
        ram.storage.commit(reserved).unwrap();
        assert_eq!(ram.storage.state.next_cookie, i64::MAX as u64);
        let over = ram
            .storage
            .reserve(EXPENSE, ROOT, b"over", (crate::REG, 0o644, 0, 0))
            .unwrap();
        let before = ram.storage.available();
        let usage = ram.storage.usage(EXPENSE);
        let pins = ram.storage.node(ROOT).unwrap().pins;
        let epoch = ram.storage.state.epoch;
        assert_eq!(ram.storage.commit(over), Err(NO_SPACE));
        assert_eq!(ram.storage.available(), before);
        assert_eq!(ram.storage.usage(EXPENSE), usage);
        assert_eq!(ram.storage.node(ROOT).unwrap().pins, pins);
        assert_eq!(ram.storage.state.epoch, epoch);
        ram.storage.cancel(over).unwrap();
        ram.storage.unlink(ROOT, b"last", EXPENSE).unwrap();
        while ram.storage.reclaim_step() {}
        assert_eq!(ram.storage.usage(EXPENSE), Usage::EMPTY);
        assert_eq!(ram.storage.state.next_cookie, i64::MAX as u64);
    }
}

#[cfg(test)]
mod page_tests {
    extern crate std;
    use super::*;

    #[test]
    fn retirement_records_and_node_growth_have_fixed_accounted_layout() {
        assert_eq!(core::mem::size_of::<RetiredPages>(), 4);
        std::println!(
            "T4 blocks layout: Overlay={} DataTruncate={} State={}",
            core::mem::size_of::<Overlay>(),
            core::mem::size_of::<DataTruncate>(),
            core::mem::size_of::<State>()
        );
        std::println!(
            "T3 layout: Node {} bytes, State {} bytes, retirement table {} bytes, nodes {}",
            core::mem::size_of::<Node>(),
            core::mem::size_of::<State>(),
            core::mem::size_of::<[RetiredPages; PAGES]>(),
            NODES
        );
    }

    const FIRST: Root = Root {
        id: 11,
        generation: 7,
    };

    fn create(storage: &mut Storage<'_>, name: &[u8]) -> Token {
        let reservation = storage
            .reserve(FIRST, ROOT, name, (crate::REG, 0o644, 1, 2))
            .unwrap();
        storage.commit(reservation).unwrap()
    }

    #[test]
    fn a_write_after_a_removal_reclaims_what_it_needs() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let storage = &mut ram.storage;
        let block = [0x5a; 16 * PAGE];
        // Three files of 1024 pages: the whole share of the account.
        for name in [b"a", b"b", b"c"] {
            let token = create(storage, name);
            for at in 0..64 {
                storage
                    .write(token, FIRST, at * block.len(), &block)
                    .unwrap();
            }
        }
        let next = create(storage, b"d");
        assert_eq!(storage.write(next, FIRST, 0, &block), Err(NO_SPACE));
        storage.unlink(ROOT, b"a", FIRST).unwrap();
        // No step of the maintenance ran: the writes take their pages from the queue.
        for at in 0..64 {
            assert_eq!(
                storage.write(next, FIRST, at * block.len(), &block),
                Ok(block.len())
            );
        }
        assert_eq!(
            storage.write(next, FIRST, 64 * block.len(), &block),
            Err(NO_SPACE)
        );
    }

    fn drain(storage: &mut Storage<'_>) -> usize {
        let mut steps = 0;
        while storage.reclaim_step() {
            steps += 1;
            assert!(steps <= PAGES + INODES);
        }
        steps
    }

    fn blocks_oracle(storage: &Storage<'_>, token: Token) -> u64 {
        let node = storage.node(token).unwrap();
        let mut result = node.boot_visible_length.div_ceil(512);
        if node.overlay != NONE {
            for (logical, &physical) in storage.state.overlays[node.overlay as usize]
                .pages
                .iter()
                .enumerate()
            {
                if physical != NONE {
                    result += 8;
                    result -= u64::from(boot_sectors(logical, node.boot_visible_length));
                }
            }
        }
        result
    }
    fn count_parity(storage: &Storage<'_>, token: Token) {
        assert_eq!(storage.blocks(token), blocks_oracle(storage, token));
        let node = storage.node(token).unwrap();
        if node.overlay != NONE {
            let overlay = &storage.state.overlays[node.overlay as usize];
            let mapped = overlay.pages.iter().filter(|&&p| p != NONE).count();
            let shadow: u16 = overlay
                .pages
                .iter()
                .enumerate()
                .filter(|(_, p)| **p != NONE)
                .map(|(logical, _)| boot_sectors(logical, node.boot_visible_length))
                .sum();
            assert_eq!(usize::from(overlay.mapped_count), mapped);
            assert_eq!(overlay.shadow_boot_sectors, shadow);
        }
    }
    fn finish_truncate(storage: &mut Storage<'_>, token: Token, length: u64) {
        let mut data = storage.prepare_data_truncate(token, length).unwrap();
        while !storage.step_data_truncate(&mut data).unwrap() {}
        storage
            .commit_data_truncate(&mut data, proto_fs::Timestamp::ZERO)
            .unwrap();
        while !storage.cancel_data_truncate(&mut data).unwrap() {}
        count_parity(storage, token);
    }

    #[test]
    fn boot_union_counters_follow_paid_publication_shrink_extension_and_gc() {
        use bootimg::rootfs::{Entry, REGULAR};
        let table = bootimg::rootfs::write::rootfs(
            &[
                Entry {
                    path: "/boot",
                    mode: REGULAR | 0o644,
                    uid: 1,
                    gid: 2,
                    file: 1,
                },
                Entry {
                    path: "/alias",
                    mode: REGULAR | 0o644,
                    uid: 1,
                    gid: 2,
                    file: 1,
                },
            ],
            3,
        )
        .unwrap();
        let payload = std::vec![b'b'; PAGE * 2 + 1];
        let image =
            bootimg::write::image(&[("init", b"init"), ("boot", &payload), ("rootfs", &table)])
                .unwrap();
        let mut index = crate::tree::Index::new();
        let tree = crate::tree::load(&image, &mut index).unwrap();
        let mut ram = crate::Ram::with_tree(proto_fs::Timestamp::ZERO, tree);
        let storage = &mut ram.storage;
        let token = storage.resolve(b"/boot").unwrap();
        assert_eq!(token, storage.resolve(b"/alias").unwrap());
        assert_eq!(storage.blocks(token), 17);
        let base = storage.filesystem_information(FIRST);
        assert_eq!(base.files, INODES as u64 + 6);
        assert_eq!(base.blocks, PAGES as u64 + 4);
        assert!(storage.state.accounts.iter().all(Option::is_none));
        storage.write(token, FIRST, PAGE * 4, b"sparse").unwrap();
        count_parity(storage, token);
        assert_eq!(storage.blocks(token), 25);
        let mut data = storage
            .prepare_data_write(token, FIRST, PAGE as u64 - 1, 2)
            .unwrap();
        while !storage.step_data_write(&mut data).unwrap() {}
        assert_eq!(storage.blocks(token), 25);
        let paid = storage.filesystem_information(FIRST);
        assert_eq!(paid.free_blocks, base.free_blocks - 3);
        storage
            .commit_data_write(&mut data, b"xy", proto_fs::Timestamp::ZERO)
            .unwrap();
        assert_eq!(storage.blocks(token), 25);
        count_parity(storage, token);
        while !storage.cancel_data_write(&mut data).unwrap() {}
        storage.write(token, FIRST, PAGE + 10, b"replace").unwrap();
        count_parity(storage, token);
        assert_eq!(storage.blocks(token), 25);
        finish_truncate(storage, token, PAGE as u64 + 513);
        assert_eq!(storage.blocks(token), 16);
        let retired = storage.filesystem_information(FIRST);
        assert_eq!(retired.free_blocks, base.free_blocks - 4);
        drain(storage);
        assert_eq!(
            storage.filesystem_information(FIRST).free_blocks,
            base.free_blocks - 2
        );
        count_parity(storage, token);
        finish_truncate(storage, token, (PAGE * 6) as u64);
        assert_eq!(storage.blocks(token), 16);
        assert_eq!(
            storage.node(token).unwrap().boot_visible_length,
            PAGE as u64 + 513
        );
        finish_truncate(storage, token, 0);
        assert_eq!(storage.blocks(token), 0);
        assert_eq!(
            storage.filesystem_information(FIRST).free_blocks,
            base.free_blocks - 2
        );
        drain(storage);
        assert_eq!(
            storage.filesystem_information(FIRST).free_blocks,
            base.free_blocks
        );
        finish_truncate(storage, token, PAGE as u64);
        assert_eq!(storage.blocks(token), 0);
    }

    #[test]
    fn full_mapping_scan_counters_and_cancel_keep_the_exact_original_map() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let storage = &mut ram.storage;
        let token = create(storage, b"full");
        for logical in 0..FILE_PAGES {
            storage.write(token, FIRST, logical * PAGE, b"x").unwrap();
        }
        count_parity(storage, token);
        assert_eq!(storage.blocks(token), 8 * FILE_PAGES as u64);
        let before = storage.filesystem_information(FIRST);
        let mut canceled = storage
            .prepare_data_truncate(token, PAGE as u64 + 1)
            .unwrap();
        while !storage.step_data_truncate(&mut canceled).unwrap() {}
        assert_eq!(canceled.mapped_count, 2);
        assert_eq!(canceled.shadow_boot_sectors, 0);
        assert_eq!(storage.blocks(token), 8 * FILE_PAGES as u64);
        while !storage.cancel_data_truncate(&mut canceled).unwrap() {}
        assert_eq!(storage.filesystem_information(FIRST), before);
        count_parity(storage, token);
        finish_truncate(storage, token, PAGE as u64 + 1);
        assert_eq!(storage.blocks(token), 16);
        drain(storage);
        assert_eq!(
            storage.filesystem_information(FIRST).free_blocks,
            PAGES as u64 - 2
        );
    }

    #[test]
    fn filesystem_free_and_root_availability_follow_reservation_cancel_and_gc() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let storage = &mut ram.storage;
        let base = storage.filesystem_information(FIRST);
        assert_eq!(
            (base.files, base.blocks),
            (INODES as u64 + 5, PAGES as u64 + 1)
        );
        assert_eq!(
            (base.available_files, base.available_blocks),
            (u64::from(INODE_SHARE), u64::from(PAGE_SHARE))
        );
        let reserve = storage
            .reserve(FIRST, ROOT, b"hidden", (crate::REG, 0o644, 1, 2))
            .unwrap();
        storage.write(reserve.token, FIRST, 0, b"hidden").unwrap();
        let paid = storage.filesystem_information(FIRST);
        assert_eq!(paid.free_files, base.free_files - 1);
        assert_eq!(paid.free_blocks, base.free_blocks - 1);
        assert_eq!(paid.available_files, base.available_files - 1);
        storage.cancel(reserve).unwrap();
        assert_eq!(storage.filesystem_information(FIRST), paid);
        assert!(storage.reclaim_step());
        assert_eq!(
            storage.filesystem_information(FIRST).free_blocks,
            base.free_blocks
        );
        assert_eq!(
            storage.filesystem_information(FIRST).free_files,
            base.free_files - 1
        );
        assert!(storage.reclaim_step());
        assert_eq!(storage.filesystem_information(FIRST), base);
    }

    #[test]
    fn lookup_matches_entry_oracle_at_full_dentry_capacity() {
        use bootimg::rootfs::{Entry, REGULAR};
        let image = crate::tree::test_image(&[Entry {
            path: "/boot",
            mode: REGULAR | 0o644,
            uid: 1,
            gid: 2,
            file: 1,
        }]);
        let mut index = crate::tree::Index::new();
        let tree = crate::tree::load(&image, &mut index).unwrap();
        let mut ram = crate::Ram::with_tree(proto_fs::Timestamp::legacy_ns(0), tree);
        let storage = &mut ram.storage;
        let directory = storage
            .reserve(FIRST, ROOT, b"directory", (crate::DIR, 0o755, 0, 0))
            .unwrap();
        let directory = storage.commit(directory).unwrap();
        let shared = create(storage, b"same");
        let nested = storage
            .reserve(FIRST, directory, b"same", (crate::REG, 0o644, 0, 0))
            .unwrap();
        let nested = storage.commit(nested).unwrap();
        let raw = create(storage, b"\xffraw");
        let _pending = storage
            .reserve(FIRST, ROOT, b"pending", (crate::REG, 0o644, 0, 0))
            .unwrap();
        let oracle = |storage: &Storage<'_>, parent, name: &[u8]| {
            (0..storage.entries())
                .find_map(|i| {
                    storage
                        .entry(parent, i)
                        .filter(|(bytes, _)| *bytes == name)
                        .map(|(_, token)| token)
                })
                .ok_or(NO_ENTRY)
        };
        for parent in [ROOT, directory] {
            for name in [
                b"same".as_slice(),
                b"\xffraw",
                b"pending",
                b"boot",
                b"",
                b"absent",
            ] {
                assert_eq!(storage.lookup(parent, name), oracle(storage, parent, name));
            }
        }
        assert_eq!(storage.lookup(ROOT, b"same"), Ok(shared));
        assert_eq!(storage.lookup(directory, b"same"), Ok(nested));
        assert_eq!(storage.lookup(ROOT, b"\xffraw"), Ok(raw));
        assert_eq!(storage.lookup(ROOT, b"pending"), Err(NO_ENTRY));
        storage.unlink(ROOT, b"boot", FIRST).unwrap();
        assert_eq!(
            storage.lookup(ROOT, b"boot"),
            oracle(storage, ROOT, b"boot")
        );
        assert_eq!(storage.lookup(ROOT, b"boot"), Err(NO_ENTRY));
        for i in 0..DENTRIES {
            if storage.available().dentries == 0 {
                break;
            }
            let root = if storage.usage(FIRST).dentries < DENTRY_SHARE {
                FIRST
            } else {
                Root {
                    id: 22,
                    generation: 9,
                }
            };
            storage
                .link(root, ROOT, std::format!("filler{i}").as_bytes(), shared)
                .unwrap();
        }
        assert_eq!(storage.available().dentries, 0);
        let last = &storage.state.dentries[DENTRIES - 1];
        let name = &last.name[..last.len as usize];
        assert!(!name.is_empty());
        assert_eq!(storage.lookup(ROOT, name), Ok(shared));
        for parent in [ROOT, directory] {
            assert_eq!(storage.lookup(parent, name), oracle(storage, parent, name));
            for i in 0..storage.entries() {
                if let Some((name, _)) = storage.entry(parent, i) {
                    assert_eq!(storage.lookup(parent, name), oracle(storage, parent, name));
                }
            }
        }
        assert_eq!(
            storage.lookup(ROOT, b"still-absent"),
            oracle(storage, ROOT, b"still-absent")
        );
        let last_name = std::vec::Vec::from(name);
        let usage = storage.usage(FIRST);
        assert_eq!(
            storage
                .reserve(FIRST, ROOT, &last_name, (crate::REG, 0o644, 0, 0))
                .err(),
            Some(proto_fs::INVALID_ARGUMENT)
        );
        assert_eq!(storage.usage(FIRST), usage);
    }

    #[test]
    fn reused_overlay_is_initialized_before_reserved_inode_publication() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::legacy_ns(0));
        let storage = &mut ram.storage;
        let old = create(storage, b"old");
        storage.write(old, FIRST, PAGE + 5, b"old bytes").unwrap();
        let slot = storage.node(old).unwrap().overlay as usize;
        storage.unlink(ROOT, b"old", FIRST).unwrap();
        assert_eq!(drain(storage), 2);
        // Free metadata may contain stale links; admission must initialize every field.
        storage.state.overlays[slot] = Overlay {
            node: old.slot,
            root: 7,
            pages: [123; FILE_PAGES],
            group_tail: [123; FILE_PAGES / 64],
            head: 123,
            mapped_count: 55,
            shadow_boot_sectors: 77,
        };
        let reservation = storage
            .reserve(FIRST, ROOT, b"new", (crate::REG, 0o644, 0, 0))
            .unwrap();
        assert_eq!(
            storage.node(reservation.token).unwrap().overlay as usize,
            slot
        );
        assert_eq!(reservation.token.slot, old.slot);
        assert!(reservation.token.generation > old.generation);
        let overlay = &storage.state.overlays[slot];
        assert_eq!(overlay.group_tail, [NONE; FILE_PAGES / 64]);
        assert_eq!(overlay.node, reservation.token.slot);
        assert_eq!(overlay.root, reservation.root);
        assert_eq!(overlay.head, NONE);
        assert!(overlay.pages.iter().all(|&page| page == NONE));
        assert_eq!(storage.usage(FIRST).pages, 0);
        assert_eq!(storage.lookup(ROOT, b"new"), Err(NO_ENTRY));
        let new = storage.commit(reservation).unwrap();
        storage
            .write(new, FIRST, FILE_PAGES * PAGE - 1, b"z")
            .unwrap();
        let mut tail = [0xa5; 8];
        assert_eq!(
            storage.read(new, (FILE_PAGES * PAGE - 8) as u64, &mut tail),
            Ok(8)
        );
        assert_eq!(tail, *b"\0\0\0\0\0\0\0z");
        assert_eq!(storage.usage(FIRST).pages, 1);
        storage.unlink(ROOT, b"new", FIRST).unwrap();
        assert_eq!(drain(storage), 2);
        assert_eq!(storage.usage(FIRST), Usage::default());
    }

    #[test]
    fn reused_backing_page_preserves_boot_prefix_and_clears_sparse_tail() {
        use bootimg::rootfs::{Entry, REGULAR};
        let image = crate::tree::test_image(&[Entry {
            path: "/boot",
            mode: REGULAR | 0o644,
            uid: 1,
            gid: 2,
            file: 1,
        }]);
        let mut index = crate::tree::Index::new();
        let tree = crate::tree::load(&image, &mut index).unwrap();
        let mut ram = crate::Ram::with_tree(proto_fs::Timestamp::legacy_ns(0), tree);
        let storage = &mut ram.storage;
        storage.data.fill(0xa5);
        let dirty = create(storage, b"dirty");
        storage.write(dirty, FIRST, 0, &[0xa5; PAGE]).unwrap();
        let dirty_overlay = storage.node(dirty).unwrap().overlay as usize;
        let physical = storage.state.overlays[dirty_overlay].pages[0];
        storage.unlink(ROOT, b"dirty", FIRST).unwrap();
        assert_eq!(drain(storage), 2);
        assert_eq!(storage.usage(FIRST).pages, 0);

        let boot = storage.resolve(b"/boot").unwrap();
        storage.write(boot, FIRST, PAGE - 1, b"z").unwrap();
        let boot_overlay = storage.node(boot).unwrap().overlay as usize;
        assert_eq!(storage.state.overlays[boot_overlay].pages[0], physical);
        let mut out = [0xa5; PAGE];
        assert_eq!(storage.read(boot, 0, &mut out), Ok(PAGE));
        assert_eq!(&out[..11], b"alpha bytes");
        assert!(out[11..PAGE - 1].iter().all(|&b| b == 0));
        assert_eq!(out[PAGE - 1], b'z');
        assert_eq!(tree.data(0), b"alpha bytes");

        storage.unlink(ROOT, b"boot", FIRST).unwrap();
        assert_eq!(drain(storage), 2);
        let sparse = create(storage, b"sparse");
        storage.write(sparse, FIRST, 2 * PAGE + 7, b"x").unwrap();
        let sparse_overlay = storage.node(sparse).unwrap().overlay as usize;
        assert_eq!(storage.state.overlays[sparse_overlay].pages[2], physical);
        let mut gap = [0xa5; 2 * PAGE + 8];
        assert_eq!(storage.read(sparse, 0, &mut gap), Ok(gap.len()));
        assert!(gap[..gap.len() - 1].iter().all(|&b| b == 0));
        assert_eq!(gap[gap.len() - 1], b'x');
        assert_eq!(storage.usage(FIRST).pages, 1);
    }
}

#[cfg(test)]
mod sorted_chain_tests {
    use super::*;
    const ACCOUNT: Root = Root {
        id: 88,
        generation: 7,
    };
    fn file(storage: &mut Storage<'_>, name: &[u8]) -> Token {
        let reservation = storage
            .reserve(ACCOUNT, ROOT, name, (crate::REG, 0o600, 0, 0))
            .unwrap();
        storage.commit(reservation).unwrap()
    }
    fn check(storage: &Storage<'_>, token: Token) {
        let overlay = &storage.state.overlays[storage.node(token).unwrap().overlay as usize];
        let mut physical = overlay.head;
        for (logical, &mapped) in overlay.pages.iter().enumerate() {
            if mapped == NONE {
                continue;
            }
            assert_eq!(physical, mapped, "logical {logical}");
            assert_eq!(
                storage.state.page_logical[physical as usize] as usize,
                logical
            );
            physical = storage.state.page_next[physical as usize];
        }
        assert_eq!(physical, NONE);
        for group in 0..FILE_PAGES / 64 {
            let expected = overlay.pages[group * 64..(group + 1) * 64]
                .iter()
                .rfind(|&&page| page != NONE)
                .copied()
                .unwrap_or(NONE);
            assert_eq!(overlay.group_tail[group], expected, "group {group}");
        }
    }
    fn paid_write(storage: &mut Storage<'_>, token: Token, logical: usize) {
        let mut write = storage
            .prepare_data_write(token, ACCOUNT, (logical * PAGE) as u64, 1)
            .unwrap();
        while !storage.step_data_write(&mut write).unwrap() {}
        storage
            .commit_data_write(&mut write, b"x", proto_fs::Timestamp::ZERO)
            .unwrap();
        assert!(storage.cancel_data_write(&mut write).unwrap());
    }
    fn truncate(storage: &mut Storage<'_>, token: Token, length: u64) {
        let mut truncate = storage.prepare_data_truncate(token, length).unwrap();
        while !storage.step_data_truncate(&mut truncate).unwrap() {}
        storage
            .commit_data_truncate(&mut truncate, proto_fs::Timestamp::ZERO)
            .unwrap();
        storage
            .commit_data_truncate(&mut truncate, proto_fs::Timestamp::ZERO)
            .unwrap();
        assert!(storage.cancel_data_truncate(&mut truncate).unwrap());
        check(storage, token);
    }
    #[test]
    fn sparse_reverse_and_permuted_insertions_keep_both_write_paths_sorted() {
        for paid in [false, true] {
            let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
            let storage = &mut ram.storage;
            let token = file(storage, b"insertion");
            for logical in [2047, 64, 63, 0, 1024, 128, 1, 1023] {
                if paid {
                    paid_write(storage, token, logical);
                } else {
                    storage.write(token, ACCOUNT, logical * PAGE, b"l").unwrap();
                }
                check(storage, token);
            }
            for i in 0..128 {
                let logical = (i * 73 + 119) % FILE_PAGES;
                if paid {
                    paid_write(storage, token, logical);
                } else {
                    storage.write(token, ACCOUNT, logical * PAGE, b"l").unwrap();
                }
                check(storage, token);
            }
            // A two-page paid insertion links the second new page after the first.
            let mut write = storage
                .prepare_data_write(token, ACCOUNT, (33 * PAGE - 1) as u64, 2)
                .unwrap();
            while !storage.step_data_write(&mut write).unwrap() {}
            storage
                .commit_data_write(&mut write, b"ab", proto_fs::Timestamp::ZERO)
                .unwrap();
            check(storage, token);
        }
    }
    #[test]
    fn full_mapping_tail_split_extend_gc_and_reuse_preserve_live_cache() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let storage = &mut ram.storage;
        let token = file(storage, b"full-chain");
        for logical in (0..FILE_PAGES).rev() {
            paid_write(storage, token, logical);
        }
        check(storage, token);
        truncate(storage, token, PAGE as u64 + 1);
        // The pages the truncation detached are owed by nobody from its commit on.
        assert_eq!(storage.usage(ACCOUNT).pages, 2);
        for _ in 0..PAGES * 2 {
            storage.reclaim_step();
        }
        assert_eq!(storage.usage(ACCOUNT).pages, 2);
        check(storage, token);
        paid_write(storage, token, 63);
        paid_write(storage, token, 64);
        paid_write(storage, token, 2047);
        check(storage, token);
        truncate(storage, token, (65 * PAGE) as u64);
        truncate(storage, token, (64 * PAGE) as u64);
        truncate(storage, token, (63 * PAGE + 17) as u64);
        truncate(storage, token, 0);
        paid_write(storage, token, 2047);
        paid_write(storage, token, 0);
        check(storage, token);
    }
    #[test]
    fn absent_tail_cancel_and_generation_failure_leave_links_and_cache_unchanged() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let storage = &mut ram.storage;
        let token = file(storage, b"sparse-tail");
        for logical in [2047, 128, 64, 0] {
            paid_write(storage, token, logical);
        }
        let mut old = storage
            .prepare_data_truncate(token, (63 * PAGE + 17) as u64)
            .unwrap();
        while !storage.step_data_truncate(&mut old).unwrap() {}
        paid_write(storage, token, 63);
        assert_eq!(
            storage.commit_data_truncate(&mut old, proto_fs::Timestamp::ZERO),
            Err(proto_fs::STALE_PROOF)
        );
        while !storage.cancel_data_truncate(&mut old).unwrap() {}
        check(storage, token);
        let mut canceled = storage
            .prepare_data_truncate(token, (63 * PAGE + 17) as u64)
            .unwrap();
        while !storage.step_data_truncate(&mut canceled).unwrap() {}
        while !storage.cancel_data_truncate(&mut canceled).unwrap() {}
        check(storage, token);
        truncate(storage, token, (62 * PAGE + 17) as u64);
        assert_eq!(
            storage.state.overlays[storage.node(token).unwrap().overlay as usize].mapped_count,
            1
        );
    }
    #[test]
    fn inode_gc_clears_only_the_popped_group_tail_and_reinitializes_reused_overlay() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let storage = &mut ram.storage;
        let token = file(storage, b"inode-cache");
        for logical in [128, 64, 1, 0] {
            paid_write(storage, token, logical);
        }
        let slot = storage.node(token).unwrap().overlay as usize;
        storage.unlink(ROOT, b"inode-cache", ACCOUNT).unwrap();
        for _ in 0..4 {
            assert!(storage.reclaim_inode_step());
            let overlay = &storage.state.overlays[slot];
            for group in 0..FILE_PAGES / 64 {
                let expected = overlay.pages[group * 64..(group + 1) * 64]
                    .iter()
                    .rfind(|&&page| page != NONE)
                    .copied()
                    .unwrap_or(NONE);
                assert_eq!(overlay.group_tail[group], expected);
            }
        }
        assert!(storage.reclaim_inode_step());
        assert_eq!(
            storage.state.overlays[slot].group_tail,
            [NONE; FILE_PAGES / 64]
        );
        let replacement = file(storage, b"replacement-cache");
        paid_write(storage, replacement, 2047);
        paid_write(storage, replacement, 0);
        check(storage, replacement);
    }
}

#[cfg(test)]
mod root_sorted_review {
    use super::*;
    const ACCOUNT: Root = Root {
        id: 89,
        generation: 9,
    };
    fn file(storage: &mut Storage<'_>) -> Token {
        let reservation = storage
            .reserve(ACCOUNT, ROOT, b"root-sorted", (crate::REG, 0o600, 0, 0))
            .unwrap();
        storage.commit(reservation).unwrap()
    }
    fn chain(storage: &Storage<'_>, token: Token) {
        let overlay = &storage.state.overlays[storage.node(token).unwrap().overlay as usize];
        let mut physical = overlay.head;
        for (logical, &mapped) in overlay.pages.iter().enumerate() {
            if mapped == NONE {
                continue;
            }
            assert_eq!(physical, mapped);
            assert_eq!(
                storage.state.page_logical[physical as usize] as usize,
                logical
            );
            physical = storage.state.page_next[physical as usize];
        }
        assert_eq!(physical, NONE);
        for group in 0..32 {
            assert_eq!(
                overlay.group_tail[group],
                overlay.pages[group * 64..(group + 1) * 64]
                    .iter()
                    .rev()
                    .find(|&&p| p != NONE)
                    .copied()
                    .unwrap_or(NONE)
            );
        }
    }
    #[test]
    fn captured_predecessor_is_rejected_after_an_intervening_legacy_insert() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let storage = &mut ram.storage;
        let token = file(storage);
        storage.write(token, ACCOUNT, 0, b"a").unwrap();
        let mut old = storage
            .prepare_data_write(token, ACCOUNT, (2047 * PAGE) as u64, 1)
            .unwrap();
        while !storage.step_data_write(&mut old).unwrap() {}
        storage.write(token, ACCOUNT, 2046 * PAGE, b"b").unwrap();
        let slot = storage.node(token).unwrap().overlay as usize;
        let maps = storage.state.overlays[slot].pages;
        let tails = storage.state.overlays[slot].group_tail;
        assert_eq!(
            storage.commit_data_write(&mut old, b"x", proto_fs::Timestamp::ZERO),
            Err(proto_fs::STALE_PROOF)
        );
        assert_eq!(storage.state.overlays[slot].pages, maps);
        assert_eq!(storage.state.overlays[slot].group_tail, tails);
        while !storage.cancel_data_write(&mut old).unwrap() {}
        assert_eq!(storage.usage(ACCOUNT).pages, 2);
        chain(storage, token);
    }
    #[test]
    fn boundary_insertions_with_one_existing_page_keep_exact_bytes_and_chain() {
        for existing in [62, 63, 64, 65] {
            let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
            let storage = &mut ram.storage;
            let token = file(storage);
            for logical in [2047, existing, 0] {
                storage.write(token, ACCOUNT, logical * PAGE, b"s").unwrap();
            }
            let offset = 64 * PAGE - 1;
            let mut write = storage
                .prepare_data_write(token, ACCOUNT, offset as u64, 2)
                .unwrap();
            while !storage.step_data_write(&mut write).unwrap() {}
            storage
                .commit_data_write(&mut write, b"XY", proto_fs::Timestamp::ZERO)
                .unwrap();
            let count = storage.usage(ACCOUNT).pages;
            storage
                .commit_data_write(&mut write, b"XY", proto_fs::Timestamp::ZERO)
                .unwrap();
            assert_eq!(storage.usage(ACCOUNT).pages, count);
            assert!(storage.cancel_data_write(&mut write).unwrap());
            let mut bytes = [0; 2];
            assert_eq!(storage.read(token, offset as u64, &mut bytes), Ok(2));
            assert_eq!(&bytes, b"XY");
            chain(storage, token);
        }
    }
}

/// The name index checked against the tables, for the host tests.
#[cfg(test)]
mod index_check {
    extern crate std;
    use super::*;
    use std::vec;

    impl Storage<'_> {
        /// Panics unless every published name is in exactly the chain of its
        /// key, no other entry is in a chain, the links agree both ways, and
        /// the counts and back references of the directories are exact.
        pub(crate) fn check_name_index(&self) {
            let total = self.entries();
            let mut seen = vec![false; total];
            for bucket in 0..BUCKETS {
                let mut previous = NONE;
                let mut at = self.state.name_heads[bucket];
                let mut guard = 0;
                while at != NONE {
                    let i = at as usize;
                    assert!(i < total, "a chain leaves the table");
                    assert!(!seen[i], "entry {i} is in a chain twice");
                    seen[i] = true;
                    assert!(self.published(i), "entry {i} is not published");
                    let (parent, name) = self.entry_key(i);
                    assert_eq!(name_bucket(parent, name), bucket, "entry {i} in a bucket");
                    assert_eq!(self.state.name_prev[i], previous, "entry {i} back link");
                    previous = at;
                    at = self.state.name_next[i];
                    guard += 1;
                    assert!(guard <= total, "a chain loops");
                }
            }
            let mut listed = vec![false; total];
            for slot in 0..NODES {
                let mut previous = NONE;
                let mut cookie = 0;
                let mut count = 0;
                let mut at = self.state.children[slot][0];
                while at != NONE {
                    let i = at as usize;
                    assert!(i < total && !listed[i], "listing of {slot} loops");
                    listed[i] = true;
                    assert!(self.published(i));
                    assert_eq!(self.entry_key(i).0.slot as usize, slot, "entry {i} listed");
                    assert!(self.entry_cookie(i) > cookie, "cookies of {slot} rise");
                    cookie = self.entry_cookie(i);
                    assert_eq!(self.state.child_prev[i], previous, "entry {i} back link");
                    previous = at;
                    at = self.state.child_next[i];
                    count += 1;
                }
                assert_eq!(self.state.children[slot][1], previous, "end of {slot}");
                assert_eq!(
                    u32::from(self.state.nodes[slot].names),
                    count,
                    "count of {slot}"
                );
            }
            for (i, &is_listed) in listed.iter().enumerate() {
                assert_eq!(is_listed, self.published(i), "entry {i} listed or not");
                if !is_listed {
                    assert_eq!(self.state.child_next[i], NONE, "entry {i} child next");
                    assert_eq!(self.state.child_prev[i], NONE, "entry {i} child prev");
                }
            }
            let mut names = vec![0u32; NODES];
            for i in 0..total {
                assert_eq!(seen[i], self.published(i), "entry {i} membership");
                if !seen[i] {
                    assert_eq!(self.state.name_next[i], NONE, "entry {i} next");
                    assert_eq!(self.state.name_prev[i], NONE, "entry {i} prev");
                } else {
                    names[self.entry_key(i).0.slot as usize] += 1;
                }
            }
            for (slot, node) in self.state.nodes.iter().enumerate() {
                if node.kind == 0 {
                    continue;
                }
                assert_eq!(u32::from(node.names), names[slot], "names of node {slot}");
                if node.kind == crate::DIR && slot != 0 && node.links != 0 {
                    let (name, target) = self
                        .entry(node.parent, node.name_entry as usize)
                        .unwrap_or_else(|| panic!("directory {slot} has no name entry"));
                    assert_eq!(target.slot as usize, slot, "name of directory {slot}");
                    assert!(!name.is_empty());
                }
            }
        }
    }
}

#[cfg(test)]
mod counter_wrap_tests {
    use super::*;
    const EXPENSE: Root = Root {
        id: 11,
        generation: 7,
    };
    #[test]
    fn each_name_counter_wrap_invalidates_an_old_creation_reservation() {
        for (names, bucket) in [(false, true), (true, false), (true, true)] {
            let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
            let slot = name_bucket(ROOT, b"new");
            ram.storage.state.nodes[ROOT.slot as usize].name_gen = 0;
            ram.storage.state.bucket_stamps[slot] = 0;
            let old = ram
                .storage
                .reserve(EXPENSE, ROOT, b"new", (crate::REG, 0o644, 0, 0))
                .unwrap();
            if names {
                ram.storage.state.nodes[ROOT.slot as usize].name_gen = u32::MAX;
            }
            if bucket {
                ram.storage.state.bucket_stamps[slot] = u32::MAX;
            }
            let rival = ram
                .storage
                .reserve(EXPENSE, ROOT, b"new", (crate::REG, 0o644, 0, 0))
                .unwrap();
            let epoch = ram.storage.state.epoch;
            ram.storage.commit(rival).unwrap();
            assert_eq!(
                ram.storage.reserved_token(old, EXPENSE),
                Err(proto_fs::STALE_PROOF)
            );
            assert_eq!(ram.storage.commit(old), Err(proto_fs::INVALID_ARGUMENT));
            assert_eq!(ram.storage.lookup(ROOT, b"new"), Ok(rival.token));
            assert_eq!(
                ram.storage.state.epoch,
                epoch + u64::from(names) + u64::from(bucket)
            );
            ram.storage.cancel(old).unwrap();
            ram.storage.check_name_index();
        }
    }
    #[test]
    fn exhausted_epoch_refuses_name_and_access_wrap_before_writes() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let pending = ram
            .storage
            .reserve(EXPENSE, ROOT, b"new", (crate::REG, 0o644, 0, 0))
            .unwrap();
        ram.storage.state.epoch = u64::MAX;
        // Capture the final epoch in a fresh reservation.
        ram.storage.cancel(pending).unwrap();
        let pending = ram
            .storage
            .reserve(EXPENSE, ROOT, b"new", (crate::REG, 0o644, 0, 0))
            .unwrap();
        ram.storage.state.bucket_stamps[pending.bucket as usize] = u32::MAX;
        let cookie = ram.storage.state.next_cookie;
        let usage = ram.storage.usage(EXPENSE);
        assert_eq!(ram.storage.commit(pending), Err(NO_SPACE));
        assert_eq!(ram.storage.state.next_cookie, cookie);
        assert_eq!(ram.storage.usage(EXPENSE), usage);
        assert_eq!(ram.storage.lookup(ROOT, b"new"), Err(NO_ENTRY));
        ram.storage.cancel(pending).unwrap();
        ram.storage.state.nodes[ROOT.slot as usize].access_gen = u32::MAX;
        let mode = ram.storage.node(ROOT).unwrap().mode;
        assert_eq!(ram.storage.set_attributes(ROOT, 0o700, 1, 2), Err(NO_SPACE));
        assert_eq!(ram.storage.node(ROOT).unwrap().mode, mode);
        assert_eq!(ram.storage.node(ROOT).unwrap().access_gen, u32::MAX);
    }
}

#[cfg(test)]
mod lock_anchor_tests {
    extern crate std;
    use super::*;
    fn root(id: u64, generation: u64) -> Root {
        Root { id, generation }
    }
    #[test]
    fn lock_anchor_preserves_empty_payer_through_repeated_account_reuse() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let old = ram.storage.lock_anchor(root(1, 3)).unwrap();
        assert_eq!(core::mem::size_of::<Account>(), 32);
        assert_eq!(ram.storage.usage(old.root()), Usage::EMPTY);
        for id in 2..602 {
            let other = ram.storage.lock_anchor(root(id, 7)).unwrap();
            assert_ne!(old.index(), other.index());
            ram.storage.release_lock_anchor(other).unwrap();
            assert_eq!(
                ram.storage.state.accounts[old.index() as usize]
                    .unwrap()
                    .key,
                old.root()
            );
        }
        ram.storage.release_lock_anchor(old).unwrap();
        assert!(ram.storage.state.accounts.iter().all(Option::is_none));
    }
    #[test]
    fn last_description_and_preparation_cannot_release_lock_retained_root() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let key = root(11, 9);
        let anchor = ram.storage.lock_anchor(key).unwrap();
        ram.storage.charge_description(key).unwrap();
        ram.storage.release_description(key);
        assert!(ram.storage.state.accounts[anchor.index() as usize].is_some());
        let preparation = ram.storage.charge_preparation(key).unwrap();
        ram.storage.release_preparation(preparation);
        assert!(ram.storage.state.accounts[anchor.index() as usize].is_some());
        let mut retained = std::vec::Vec::new();
        for _ in 0..512 {
            retained.push(ram.storage.retain_lock_anchor(&anchor).unwrap());
        }
        assert_eq!(ram.storage.preparations_used(), 0);
        assert_eq!(
            ram.storage.state.accounts[anchor.index() as usize]
                .unwrap()
                .pending,
            0
        );
        assert_eq!(ram.storage.usage(key), Usage::EMPTY);
        ram.storage.release_lock_anchor(anchor).unwrap();
        for anchor in retained {
            ram.storage.release_lock_anchor(anchor).unwrap();
        }
        assert!(ram.storage.state.accounts.iter().all(Option::is_none));
    }
    #[test]
    fn stale_lock_anchor_cannot_debit_a_new_root_generation() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let old_key = root(12, 1);
        let old = ram.storage.lock_anchor(old_key).unwrap();
        let index = old.index();
        ram.storage.release_lock_anchor(old).unwrap();
        let new = ram.storage.lock_anchor(root(12, 2)).unwrap();
        assert_eq!(new.index(), index);
        let stale = LockAnchor {
            index,
            key: old_key,
        };
        assert_eq!(
            ram.storage.retain_lock_anchor(&stale),
            Err(proto_fs::INVALID_ARGUMENT)
        );
        assert_eq!(
            ram.storage.release_lock_anchor(stale),
            Err(proto_fs::INVALID_ARGUMENT)
        );
        let bad = LockAnchor {
            index: u16::MAX,
            key: new.root(),
        };
        assert_eq!(
            ram.storage.retain_lock_anchor(&bad),
            Err(proto_fs::INVALID_ARGUMENT)
        );
        assert_eq!(
            ram.storage.release_lock_anchor(bad),
            Err(proto_fs::INVALID_ARGUMENT)
        );
        assert_eq!(
            ram.storage.state.accounts[index as usize]
                .unwrap()
                .lock_refs,
            1
        );
        ram.storage.release_lock_anchor(new).unwrap();
    }
    #[test]
    fn terminal_lock_retention_counter_refuses_before_any_effect() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let anchor = ram.storage.lock_anchor(root(13, 3)).unwrap();
        let index = anchor.index() as usize;
        ram.storage.state.accounts[index]
            .as_mut()
            .unwrap()
            .lock_refs = u16::MAX;
        assert_eq!(ram.storage.lock_anchor(anchor.root()), Err(NO_SPACE));
        assert_eq!(ram.storage.retain_lock_anchor(&anchor), Err(NO_SPACE));
        let account = ram.storage.state.accounts[index].unwrap();
        assert_eq!(account.key, anchor.root());
        assert_eq!(account.lock_refs, u16::MAX);
        assert_eq!(account.usage, Usage::EMPTY);
        assert_eq!(account.pending, 0);
        ram.storage.state.accounts[index]
            .as_mut()
            .unwrap()
            .lock_refs = 1;
        ram.storage.release_lock_anchor(anchor).unwrap();
    }
    #[test]
    fn full_lock_retained_accounts_refuse_until_one_exact_lifetime_releases() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let mut anchors = std::vec::Vec::new();
        for id in 0..ROOTS {
            anchors.push(ram.storage.lock_anchor(root(id as u64, 7)).unwrap());
        }
        assert_eq!(ram.storage.lock_anchor(root(999, 2)), Err(NO_SPACE));
        let old = anchors.remove(17);
        let index = old.index();
        ram.storage.release_lock_anchor(old).unwrap();
        let new = ram.storage.lock_anchor(root(999, 2)).unwrap();
        assert_eq!(new.index(), index);
        for anchor in &anchors {
            assert_eq!(
                ram.storage.state.accounts[anchor.index() as usize]
                    .unwrap()
                    .key,
                anchor.root()
            );
        }
        for anchor in anchors {
            ram.storage.release_lock_anchor(anchor).unwrap();
        }
        ram.storage.release_lock_anchor(new).unwrap();
        assert!(ram.storage.state.accounts.iter().all(Option::is_none));
    }
}

/// Alignment is checked for this borrow, without imposing an alignment contract
/// on Storage's arbitrary byte backing. The returned words own their values.
#[inline(always)]
fn lock_words(bytes: &[u8]) -> [u64; 5] {
    assert_eq!(bytes.len(), 40);
    // SAFETY: every u64 bit pattern is valid; align_to returns only aligned words
    // and shares the immutable borrow without retaining a pointer beyond it.
    let (prefix, words, suffix) = unsafe { bytes.align_to::<u64>() };
    if prefix.is_empty() && suffix.is_empty() {
        return [
            u64::from_le(words[0]),
            u64::from_le(words[1]),
            u64::from_le(words[2]),
            u64::from_le(words[3]),
            u64::from_le(words[4]),
        ];
    }
    let mut words = [0; 5];
    for (word, bytes) in words.iter_mut().zip(bytes.as_chunks::<8>().0) {
        *word = u64::from_le_bytes(*bytes);
    }
    words
}
#[cfg(test)]
#[test]
fn aligned_and_unaligned_lock_backing_decode_identical_words() {
    #[repr(align(8))]
    struct Aligned([u8; 48]);
    let mut backing = Aligned([0; 48]);
    for i in 0..40 {
        backing.0[i] = i as u8;
    }
    let aligned = lock_words(&backing.0[..40]);
    backing.0.copy_within(..40, 1);
    let unaligned = lock_words(&backing.0[1..41]);
    assert_eq!(aligned, unaligned);
    assert_eq!(aligned[0], 0x0706050403020100);
    assert_eq!(aligned[4], 0x2726252423222120);
}
