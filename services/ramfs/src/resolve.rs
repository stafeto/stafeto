// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Retained byte paths. Every step handles one component, eight names or one link.
//!
//! What a walk and its proofs hold on to, and what raises it:
//! - the epoch of the moves (`State::epoch`) rises when a directory moves
//!   (rename of a directory); a walk in another epoch starts again, and so
//!   does a preparation that walked the ancestors of a directory;
//! - the access count of a directory (`Node::access_gen`) rises with its mode
//!   or owner; a walk in a chain of names that sees it changed takes its
//!   component again, with the search permission;
//! - bucket and directory name counters rise when a name comes or leaves.
//!   A name proof is stale when both counters change. Foreign bucket edits
//!   retain a live cursor in that bucket. Times, mode, owner and bytes of a
//!   file leave the counters unchanged.

use crate::authority::Identity;
use crate::metadata::{MetadataPath, MetadataProof};
use crate::namespace::{Edge, Location, NamespacePath, NamespaceProof, RawSyntax};
use crate::storage::{CHAIN_PORTION, NONE, Pin, ROOT, SYMLINK, Storage, Token};
use proto_fs::{LOOP, MAX_PATH, NAME_TOO_LONG, NO_ENTRY, NOT_DIRECTORY, REDIRECT, STALE_PROOF};

pub struct Resolve {
    original: [u8; MAX_PATH],
    path: [u8; MAX_PATH],
    length: usize,
    original_len: usize,
    pub base: Token,
    current: Token,
    at: usize,
    end: usize,
    /// The next entry of the chain of the name being looked for, or NONE.
    search: u16,
    /// The entry of the last name the walk matched, or NONE.
    found: u16,
    looking: bool,
    /// The count of the changes of the mode and owner of the directory
    /// `current` when its component began.
    access_gen: u32,
    /// The bucket of the name being looked for and its count of changes when
    /// the lookup began.
    bucket: u16,
    bucket_stamp: u32,
    name_gen: u32,
    link: Option<Token>,
    links: u8,
    epoch: u64,
    pub identity: Identity,
    follow: bool,
    intent: Intent,
    edge_parent: Option<Token>,
    /// The bucket of the name of the edge and its count when the walk took
    /// the edge (NONE for an edge that has no name: `.` and `..`).
    edge_bucket: u16,
    edge_stamp: u32,
    edge_name_gen: u32,
    edge_start: usize,
    edge_end: usize,
    missing: bool,
    result: Option<Token>,
    /// Restarts of the walk the resolver made by itself: a move of a
    /// directory, a change of the authority or of the identity between two
    /// steps, or a name that came to the bucket of a name proved missing.
    pub restarts: u32,
    /// Holds bytes only and walks nothing (see `scratch`).
    inert: bool,
    /// The pins are gone (see `retire`).
    retired: bool,
    /// The walk ended in a redirect: `path` holds the absolute path to continue with.
    redirected: bool,
    /// The walk belongs to a POSIX session of an image whose root is layered: a result that writes
    /// outside the pass-through names is refused (`guard_layered`).
    guard: bool,
    /// Whether an `Intent::Metadata` walk is for a change of the attributes (chmod, chown, times)
    /// and not for a check of access.
    guard_metadata: bool,
    /// The walk belongs to a POSIX session of an image whose root is layered: the expansion of a
    /// link and a `..` end it with a redirect that routes by the path (`bounce_layered`), so the
    /// merged view decides what they lead to.
    bounce: bool,
    /// The walk is for the new name of `link`, which is made or refused with EEXIST; the same role
    /// of `rename` replaces what it finds.
    link_destination: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Intent {
    Lookup { follow: bool },
    Open { flags: u32 },
    Metadata { path: MetadataPath },
    DirectoryCreate,
    FifoCreate,
    SymbolicLinkCreate,
    Namespace { path: NamespacePath },
}
impl Intent {
    fn follows(self) -> bool {
        match self {
            Self::Lookup { follow } => follow,
            Self::Metadata { path } => path.follow,
            Self::Open { flags } => {
                flags & proto_fs::NO_FOLLOW == 0
                    && flags & (proto_fs::CREATE | proto_fs::EXCLUSIVE)
                        != proto_fs::CREATE | proto_fs::EXCLUSIVE
            }
            Self::DirectoryCreate | Self::FifoCreate | Self::SymbolicLinkCreate => false,
            Self::Namespace { path } => matches!(path, NamespacePath::LinkSource { follow: true }),
        }
    }
    fn permits_missing(self) -> bool {
        matches!(
            self,
            Self::DirectoryCreate
                | Self::FifoCreate
                | Self::SymbolicLinkCreate
                | Self::Namespace {
                    path: NamespacePath::Destination
                }
        ) || matches!(self, Self::Open { flags } if flags & proto_fs::CREATE != 0)
    }
}
/// The exact naming edge remains borrowed from the retained resolver path.
pub struct ResultProof<'a> {
    pub parent: Token,
    pub leaf: &'a [u8],
    pub target: Option<Token>,
    pub trailing_slash: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    More,
    Found(Token),
    Missing(Token),
}
impl Resolve {
    pub fn new(
        storage: &mut Storage<'_>,
        path: &[u8],
        base: Token,
        identity: Identity,
        follow: bool,
    ) -> Result<Self, u32> {
        Self::with_intent(storage, path, base, identity, Intent::Lookup { follow })
    }
    pub fn with_intent(
        storage: &mut Storage<'_>,
        path: &[u8],
        base: Token,
        identity: Identity,
        intent: Intent,
    ) -> Result<Self, u32> {
        if path.is_empty() {
            return Err(NO_ENTRY);
        }
        if path.len() > MAX_PATH {
            return Err(NAME_TOO_LONG);
        }
        if path.contains(&0) {
            return Err(proto_fs::INVALID_ARGUMENT);
        }
        let base = if path[0] == b'/' { ROOT } else { base };
        storage.pin(base, Pin::Pending)?;
        let mut original = [0; MAX_PATH];
        original[..path.len()].copy_from_slice(path);
        Ok(Self {
            path: original,
            original,
            original_len: path.len(),
            length: path.len(),
            base,
            current: base,
            at: 0,
            end: 0,
            search: NONE,
            found: NONE,
            looking: false,
            access_gen: 0,
            bucket: 0,
            bucket_stamp: 0,
            name_gen: 0,
            link: None,
            links: 0,
            epoch: storage.state.epoch,
            identity,
            follow: intent.follows(),
            intent,
            edge_parent: None,
            edge_bucket: NONE,
            edge_stamp: 0,
            edge_name_gen: 0,
            edge_start: 0,
            edge_end: 0,
            missing: false,
            result: None,
            restarts: 0,
            inert: false,
            retired: false,
            redirected: false,
            guard: false,
            guard_metadata: false,
            bounce: false,
            link_destination: false,
        })
    }
    /// A resolver that only carries bytes of 0 to 511: the contents of a new
    /// link, or the empty path of an operation on a descriptor. It never
    /// walks; its working buffer is free for a result once nothing else needs it.
    pub fn scratch(storage: &mut Storage<'_>, bytes: &[u8]) -> Result<Self, u32> {
        if bytes.len() > MAX_PATH {
            return Err(NAME_TOO_LONG);
        }
        storage.pin(ROOT, Pin::Pending)?;
        let mut original = [0; MAX_PATH];
        original[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            path: original,
            original,
            original_len: bytes.len(),
            length: bytes.len(),
            base: ROOT,
            current: ROOT,
            at: 0,
            end: 0,
            search: NONE,
            found: NONE,
            looking: false,
            access_gen: 0,
            bucket: 0,
            bucket_stamp: 0,
            name_gen: 0,
            link: None,
            links: 0,
            epoch: storage.state.epoch,
            identity: Identity {
                uid: 0,
                gid: 0,
                groups: proto_process::Groups::EMPTY,
            },
            follow: false,
            intent: Intent::Lookup { follow: false },
            edge_parent: None,
            edge_bucket: NONE,
            edge_stamp: 0,
            edge_name_gen: 0,
            edge_start: 0,
            edge_end: 0,
            missing: false,
            result: None,
            restarts: 0,
            inert: true,
            retired: false,
            redirected: false,
            guard: false,
            guard_metadata: false,
            bounce: false,
            link_destination: false,
        })
    }
    /// Whether the walk is in the chain of a name.
    #[cfg(test)]
    pub(crate) fn looking_in(&self, directory: Token) -> bool {
        self.looking && self.current == directory
    }
    pub fn is_inert(&self) -> bool {
        self.inert
    }
    /// The working buffer, free once the resolution has ended for good.
    pub fn buffer(&mut self) -> &mut [u8; MAX_PATH] {
        &mut self.path
    }
    pub fn buffer_ref(&self) -> &[u8; MAX_PATH] {
        &self.path
    }
    /// Starts the walk again from the original path without counting a restart.
    pub fn rewind(&mut self, storage: &mut Storage<'_>, identity: Identity) -> Result<(), u32> {
        if self.inert {
            return Ok(());
        }
        self.restart(storage, identity)
    }
    /// Releases every pin and keeps the bytes. The walk cannot go on.
    pub fn retire(&mut self, storage: &mut Storage<'_>) {
        if self.retired {
            return;
        }
        self.retired = true;
        if let Some(result) = self.result.take() {
            let _ = storage.unpin(result, Pin::Pending);
        }
        if let Some(parent) = self.edge_parent.take() {
            let _ = storage.unpin(parent, Pin::Pending);
        }
        let _ = storage.unpin(self.base, Pin::Pending);
    }
    fn restart(&mut self, storage: &mut Storage<'_>, identity: Identity) -> Result<(), u32> {
        if let Some(result) = self.result.take() {
            storage.unpin(result, Pin::Pending)?;
        }
        if let Some(parent) = self.edge_parent.take() {
            storage.unpin(parent, Pin::Pending)?;
        }
        self.missing = false;
        self.path = self.original;
        self.length = self.original_len;
        self.current = self.base;
        self.at = 0;
        self.end = 0;
        self.search = NONE;
        self.found = NONE;
        self.looking = false;
        self.link = None;
        self.links = 0;
        self.redirected = false;
        self.epoch = storage.state.epoch;
        self.identity = identity;
        Ok(())
    }
    /// The admitted raw pathname survives link expansion and traversal restarts.
    pub fn original_path(&self) -> &[u8] {
        &self.original[..self.original_len]
    }
    /// A new authentic authority generation invalidates a proof even if IDs match.
    pub fn invalidate(&mut self) {
        self.epoch = 0;
    }
    /// The absolute path a walk that ended in REDIRECT continues with, and the links it had
    /// expanded.
    pub fn redirect(&self) -> Option<(&[u8], u32)> {
        self.redirected
            .then(|| (&self.path[..self.length], u32::from(self.links)))
    }
    pub fn step(&mut self, storage: &mut Storage<'_>, identity: Identity) -> Result<Progress, u32> {
        if self.redirected {
            return Err(REDIRECT);
        }
        if self.epoch != storage.state.epoch || self.identity != identity {
            self.restarts = self.restarts.saturating_add(1);
            self.restart(storage, identity)?;
            return Ok(Progress::More);
        }
        if let Some(result) = self.result {
            return Ok(Progress::Found(result));
        }
        if self.missing
            && self.edge_bucket != NONE
            && !storage.name_unchanged(
                self.edge_parent.ok_or(STALE_PROOF)?,
                self.edge_bucket,
                self.edge_stamp,
                self.edge_name_gen,
            )?
        {
            // A name came to the bucket since: the name is perhaps there.
            self.restarts = self.restarts.saturating_add(1);
            self.restart(storage, identity)?;
            return Ok(Progress::More);
        }
        if self.missing {
            return Ok(Progress::Missing(
                self.edge_parent.expect("retained missing parent"),
            ));
        }
        // A change of the mode or owner of the directory the walk stands in
        // sends the walk back to the start of this component: its search
        // permission, the head of its chain and a link found in it are taken
        // again. A name edit in this directory and bucket restarts the
        // component too. Foreign edits retain a live cursor in the bucket.
        // The components behind stay as they were.
        if (self.looking || self.link.is_some())
            && (storage.node(self.current)?.access_gen != self.access_gen
                || self.looking
                    && storage.stamp(self.bucket as usize) != self.bucket_stamp
                    && (storage.node(self.current)?.name_gen != self.name_gen
                        || !storage.chain_cursor_valid(self.search, self.bucket)))
        {
            self.looking = false;
            self.link = None;
            self.search = NONE;
        }
        if let Some(link) = self.link.take() {
            if self.links == 32 {
                return Err(LOOP);
            }
            self.links += 1;
            let len = storage.node(link)?.length as usize;
            let rest = self.length - self.end;
            if len == 0 {
                return Err(NO_ENTRY);
            }
            if len + rest > MAX_PATH {
                return Err(NAME_TOO_LONG);
            }
            let mut replacement = [0; MAX_PATH];
            storage.read(link, 0, &mut replacement[..len])?;
            if self.bounces(storage) || (replacement[0] == b'/' && self.reaches_root(storage)) {
                return self.bounce_link(&replacement[..len]);
            }
            replacement[len..len + rest].copy_from_slice(&self.path[self.end..self.length]);
            if replacement[0] == b'/' {
                self.current = ROOT;
            }
            self.path = replacement;
            self.length = len + rest;
            self.at = 0;
            self.looking = false;
            return Ok(Progress::More);
        }
        if !self.looking {
            while self.at < self.length && self.path[self.at] == b'/' {
                self.at += 1;
            }
            if self.at == self.length {
                if self.path[self.length - 1] == b'/'
                    && storage.node(self.current)?.kind != crate::DIR
                    && !matches!(
                        self.intent,
                        Intent::DirectoryCreate | Intent::FifoCreate | Intent::SymbolicLinkCreate
                    )
                    && !matches!(self.intent, Intent::Open { flags }
                        if flags & (proto_fs::CREATE | proto_fs::EXCLUSIVE) == proto_fs::CREATE | proto_fs::EXCLUSIVE)
                {
                    return Err(NOT_DIRECTORY);
                }
                self.layered_refusal(storage, false)?;
                storage.pin(self.current, Pin::Pending)?;
                self.result = Some(self.current);
                return Ok(Progress::Found(self.current));
            }
            let directory = storage.node(self.current)?;
            if directory.kind != crate::DIR {
                return Err(NOT_DIRECTORY);
            }
            if !identity.permits(directory, 1) {
                return Err(proto_fs::ACCESS_DENIED);
            }
            let directory_parent = directory.parent;
            self.end = self.at;
            while self.end < self.length && self.path[self.end] != b'/' {
                self.end += 1;
            }
            let name = &self.path[self.at..self.end];
            if name.len() > 255 {
                return Err(NAME_TOO_LONG);
            }
            if name == b"." || name == b".." {
                let parent_component = name == b"..";
                if parent_component && self.bounces(storage) {
                    return self.bounce_parent();
                }
                // A walk from a directory other than the root (a descriptor) that goes up to the
                // root leaves the pass-through names: the layer service routes what is left.
                if parent_component
                    && self.current != ROOT
                    && directory_parent == ROOT
                    && self.reaches_root(storage)
                {
                    return self.redirect_to(b"");
                }
                if self.final_component() {
                    self.capture_edge(storage, false)?;
                }
                if parent_component {
                    self.current = directory_parent;
                }
                self.at = self.end;
                return Ok(Progress::More);
            }
            if self.current == ROOT && storage.state.mount() == Some(name) {
                return self.redirect_to_mount(storage.state.mount().map_or(0, <[u8]>::len));
            }
            // A link led below `/proc`, whose nodes the POSIX layer makes: the rest of the walk
            // belongs to it, as to the service of a mount. The nodes of `/proc` asked by name
            // stay here, where no directory has them, and so does a link that goes up from
            // `/proc` again, which the tree walks.
            if self.current == ROOT
                && self.links != 0
                && name == b"proc"
                && self.goes_below()
                && !cfg!(feature = "break-ramfs-proc-link")
            {
                let proc = name.len();
                return self.redirect_to_mount(proc);
            }
            self.access_gen = directory.access_gen;
            self.name_gen = directory.name_gen;
            let bucket = crate::storage::name_bucket(self.current, &self.path[self.at..self.end]);
            self.bucket = bucket as u16;
            self.bucket_stamp = storage.stamp(bucket);
            self.search = storage.name_head(self.current, &self.path[self.at..self.end]);
            self.looking = true;
        }
        for _ in 0..CHAIN_PORTION {
            if self.search == NONE {
                if self.final_component() && self.intent.permits_missing() {
                    // A new name may end in a slash when a directory can take it:
                    // the journal of the operation decides whether one can.
                    if self.path[self.length - 1] == b'/'
                        && !matches!(
                            self.intent,
                            Intent::DirectoryCreate
                                | Intent::Namespace {
                                    path: NamespacePath::Destination
                                }
                        )
                    {
                        return Err(NO_ENTRY);
                    }
                    self.capture_edge(storage, true)?;
                    self.layered_refusal(storage, true)?;
                    self.missing = true;
                    return Ok(Progress::Missing(self.current));
                }
                return Err(NO_ENTRY);
            }
            let i = self.search;
            self.search = storage.name_next(i);
            if let Some((name, token)) = storage.entry(self.current, i as usize)
                && name == &self.path[self.at..self.end]
            {
                self.found = i;
                let node = storage.node(token)?;
                if node.kind == SYMLINK
                    && (self.follow
                        || !self.final_component()
                        || (self.end < self.length
                            && !matches!(
                                self.intent,
                                Intent::DirectoryCreate
                                    | Intent::FifoCreate
                                    | Intent::SymbolicLinkCreate
                            )
                            && !matches!(self.intent, Intent::Open { flags }
                                if flags & (proto_fs::CREATE | proto_fs::EXCLUSIVE)
                                    == proto_fs::CREATE | proto_fs::EXCLUSIVE)))
                {
                    self.link = Some(token);
                } else {
                    if self.final_component() {
                        self.capture_edge(storage, true)?;
                    }
                    self.current = token;
                    self.at = self.end;
                }
                self.looking = false;
                return Ok(Progress::More);
            }
        }
        Ok(Progress::More)
    }
    /// Whether what follows the component the walk stands at names something below it: the first
    /// part that is not empty and not `.` is there and is not `..`.
    fn goes_below(&self) -> bool {
        self.path[self.end..self.length]
            .split(|&byte| byte == b'/')
            .find(|part| !matches!(*part, b"" | b"."))
            .is_some_and(|part| part != b"..")
    }

    /// The walk stands before the name of the mount point below the root, whether the tree has such
    /// a directory or not: the rest of the walk belongs to the service of the volume. The path
    /// becomes the absolute one, the mount point and what follows it.
    fn redirect_to_mount(&mut self, name: usize) -> Result<Progress, u32> {
        // The name is the component the walk stands at: path[at..end].
        let rest = self.length - self.end;
        let length = 1 + name + rest;
        if length > MAX_PATH {
            return Err(NAME_TOO_LONG);
        }
        let mut path = [0; MAX_PATH];
        path[0] = b'/';
        path[1..=name].copy_from_slice(&self.path[self.at..self.end]);
        path[1 + name..length].copy_from_slice(&self.path[self.end..self.length]);
        self.path = path;
        self.length = length;
        self.redirected = true;
        Err(REDIRECT)
    }
    /// Makes this walk refuse a result that writes outside the pass-through names of the layered
    /// root (READ_ONLY_FILESYSTEM): the service sets it for the sessions of POSIX processes in an
    /// image whose root the layer service decides. `metadata_writes` says an `Intent::Metadata`
    /// walk changes attributes. A guarded walk bounces too (`bounce_layered`); the flag is not set
    /// here, since a store of it in this call costs the start of a change about 3,000 ticks of
    /// the 20,410 it may take.
    pub fn guard_layered(&mut self, metadata_writes: bool) {
        self.guard = true;
        self.guard_metadata = metadata_writes;
    }
    /// The walk of the new name of `link` (`link_destination`).
    pub fn for_link(&mut self) {
        self.link_destination = true;
    }

    /// Makes this walk of a POSIX session of a layered image end with a redirect that routes by
    /// the path where it would expand a link or go to the parent: the layer service owns the names
    /// of the root, so what a link or a `..` leads to is its merged view's to say. Only a walk
    /// that starts at the root bounces (the paths of the layered root are absolute); the
    /// path the redirect carries is the root's own and has the dots of a link's text applied to
    /// the directory the link lies in.
    pub fn bounce_layered(&mut self) {
        self.bounce = true;
    }

    /// A walk of a POSIX session of a layered image that does not start at the root (a path against
    /// a descriptor) still bounces where it reaches the root: by an absolute link or by a `..`
    /// from a directory just below it. The break leaves the walk to expand them itself.
    fn reaches_root(&self, storage: &Storage<'_>) -> bool {
        (self.bounce || self.guard)
            && !self.inert
            && storage.state.bouncing()
            && !cfg!(feature = "break-layered-guard")
    }

    fn bounces(&self, storage: &Storage<'_>) -> bool {
        (self.bounce || self.guard) && self.base == ROOT && !self.inert && storage.state.bouncing()
    }

    /// The names the walk has entered, as a path: every one is a plain name of the original path
    /// (a link or a `..` ends the walk before it is taken), so the directory the walk stands in is
    /// that path. The bytes and their count; the root is empty.
    #[cold]
    #[inline(never)]
    fn entered(&self) -> ([u8; MAX_PATH], usize) {
        let mut out = [0; MAX_PATH];
        let mut len = 0;
        for part in self.path[..self.at.min(self.length)].split(|&b| b == b'/') {
            if part.is_empty() || part == b"." {
                continue;
            }
            if len + 1 + part.len() > MAX_PATH {
                break;
            }
            out[len] = b'/';
            out[len + 1..len + 1 + part.len()].copy_from_slice(part);
            len += 1 + part.len();
        }
        (out, len)
    }

    /// Ends the walk with the redirect whose path is `head` and what is left of the path after
    /// the component the walk stands at (the root when both are empty). The rest moves inside the
    /// path where it stands: an array made for it would cost a zeroing and a copy of 511 bytes,
    /// 3.5 ticks a byte under -icount.
    #[cold]
    #[inline(never)]
    fn redirect_to(&mut self, head: &[u8]) -> Result<Progress, u32> {
        let rest_at = self.end.min(self.length);
        let rest_len = self.length - rest_at;
        let total = head.len() + rest_len;
        if total > MAX_PATH {
            return Err(NAME_TOO_LONG);
        }
        self.path
            .copy_within(rest_at..rest_at + rest_len, head.len());
        self.path[..head.len()].copy_from_slice(head);
        let mut length = total;
        if length == 0 {
            self.path[0] = b'/';
            length = 1;
        }
        self.length = length;
        self.redirected = true;
        Err(REDIRECT)
    }

    /// The link the walk stands at, with the text `text`: the path of the redirect is the text
    /// (an absolute one stands alone, a relative one follows the directory the link lies in, and
    /// the `..` it begins with take that directory's last names) and what is left of the path.
    #[cold]
    #[inline(never)]
    fn bounce_link(&mut self, text: &[u8]) -> Result<Progress, u32> {
        if text[0] == b'/' {
            return self.redirect_to(text);
        }
        let (dir, mut dir_len) = self.entered();
        let mut text = text;
        // Leading `..` of the text go up the directory the link is in.
        loop {
            let (first, tail) = match text.iter().position(|&b| b == b'/') {
                Some(i) => (&text[..i], Some(&text[i + 1..])),
                None => (text, None),
            };
            if first != b".." {
                break;
            }
            dir_len = dir[..dir_len].iter().rposition(|&b| b == b'/').unwrap_or(0);
            match tail {
                Some(t) => text = t,
                None => {
                    text = b"";
                    break;
                }
            }
        }
        let mut joined = dir;
        let mut len = dir_len;
        if !text.is_empty() {
            if len + 1 + text.len() > MAX_PATH {
                return Err(NAME_TOO_LONG);
            }
            joined[len] = b'/';
            joined[len + 1..len + 1 + text.len()].copy_from_slice(text);
            len += 1 + text.len();
        }
        self.redirect_to(&joined[..len])
    }

    /// The walk stands at a `..`: the redirect is the directory above the one the walk stands in
    /// and what is left of the path after the `..`.
    #[cold]
    #[inline(never)]
    fn bounce_parent(&mut self) -> Result<Progress, u32> {
        let (dir, dir_len) = self.entered();
        let up = dir[..dir_len].iter().rposition(|&b| b == b'/').unwrap_or(0);
        self.redirect_to(&dir[..up])
    }

    /// The refusal of a result that writes below the layered root: the directory the name lies in
    /// (or the root, for a name of the root itself) must be one of the pass-through names or lie
    /// below one; the root takes the creation of a pass-through directory alone.
    fn layered_refusal(&self, storage: &Storage<'_>, missing: bool) -> Result<(), u32> {
        if !self.guard || !storage.state.guarded() || cfg!(feature = "break-layered-guard") {
            return Ok(());
        }
        let writes = match self.intent {
            Intent::Lookup { .. } => false,
            Intent::Open { flags } => {
                flags & 3 != proto_fs::READ_ONLY
                    || flags & (proto_fs::CHANGES | proto_fs::TRUNCATE) != 0
                    || (missing && flags & proto_fs::CREATE != 0)
            }
            Intent::Metadata { .. } => self.guard_metadata,
            Intent::DirectoryCreate
            | Intent::FifoCreate
            | Intent::SymbolicLinkCreate
            | Intent::Namespace { .. } => true,
        };
        if !writes || (!missing && self.only_creates()) {
            // A call that only creates a name finds it there: it answers EEXIST itself and
            // writes nothing (POSIX: EEXIST before EROFS).
            return Ok(());
        }
        let dir = if missing {
            self.current
        } else {
            self.edge_parent.unwrap_or(self.current)
        };
        if dir == ROOT {
            let leaf = &self.path[self.edge_start..self.edge_end];
            return if missing
                && matches!(self.intent, Intent::DirectoryCreate)
                && proto_fs::names::PASS_THROUGH.contains(&leaf)
            {
                Ok(())
            } else {
                Err(proto_fs::READ_ONLY_FILESYSTEM)
            };
        }
        match storage.below_root(dir) {
            Some(top) if storage.is_pass_through(top) => Ok(()),
            _ => Err(proto_fs::READ_ONLY_FILESYSTEM),
        }
    }

    /// Whether the walk is of a call that writes by making a new name and no other way.
    fn only_creates(&self) -> bool {
        match self.intent {
            Intent::DirectoryCreate | Intent::FifoCreate | Intent::SymbolicLinkCreate => true,
            Intent::Open { flags } => {
                flags & (proto_fs::CREATE | proto_fs::EXCLUSIVE)
                    == proto_fs::CREATE | proto_fs::EXCLUSIVE
            }
            Intent::Namespace {
                path: NamespacePath::Destination,
            } => self.link_destination,
            _ => false,
        }
    }

    fn final_component(&self) -> bool {
        self.path[self.end..self.length]
            .iter()
            .all(|&byte| byte == b'/')
    }
    /// Takes the edge into `current`; `named` when the component is a name
    /// of the chain just followed (and not `.` or `..`).
    fn capture_edge(&mut self, storage: &mut Storage<'_>, named: bool) -> Result<(), u32> {
        storage.pin(self.current, Pin::Pending)?;
        if let Some(parent) = self.edge_parent.replace(self.current) {
            storage.unpin(parent, Pin::Pending)?;
        }
        (self.edge_bucket, self.edge_stamp) = if named {
            (self.bucket, self.bucket_stamp)
        } else {
            (NONE, 0)
        };
        self.edge_name_gen = self.name_gen;
        self.edge_start = self.at;
        self.edge_end = self.end;
        Ok(())
    }
    /// A namespace proof retains the original syntax and the authentic search identity.
    pub fn namespace_proof(
        &self,
        storage: &Storage<'_>,
        identity: Identity,
        path: NamespacePath,
    ) -> Result<NamespaceProof<'_>, u32> {
        let intent = match path {
            NamespacePath::CreateDirectory => Intent::DirectoryCreate,
            NamespacePath::CreateFifo => Intent::FifoCreate,
            NamespacePath::CreateSymbolicLink => Intent::SymbolicLinkCreate,
            NamespacePath::ReadLink => Intent::Lookup { follow: false },
            _ => Intent::Namespace { path },
        };
        let proof = self.result_proof(storage, identity, intent)?;
        let location = if proof.target.is_none() || self.found == NONE {
            Location::Missing
        } else {
            storage.namespace_location(self.found as usize)?
        };
        let (bucket, stamp) = if self.edge_parent.is_some() {
            (self.edge_bucket, self.edge_stamp)
        } else {
            (NONE, 0)
        };
        Ok(NamespaceProof {
            edge: Edge {
                parent: proof.parent,
                target: proof.target,
                location,
                bucket,
                stamp,
                name_gen: self.edge_name_gen,
                syntax: RawSyntax::of(self.original_path()),
            },
            leaf: proof.leaf,
            role: path,
            identity,
            epoch: self.epoch,
        })
    }
    /// Current-directory paths use the authentic retained search result.
    pub fn cwd_proof(
        &self,
        storage: &Storage<'_>,
        identity: Identity,
    ) -> Result<crate::cwd::CwdProof, u32> {
        let proof = self.result_proof(storage, identity, Intent::Lookup { follow: true })?;
        Ok(crate::cwd::CwdProof {
            target: proof.target.ok_or(NO_ENTRY)?,
            identity,
            epoch: self.epoch,
        })
    }
    /// Metadata proofs preserve the requested follow and real/effective search role.
    pub fn metadata_proof(
        &self,
        storage: &Storage<'_>,
        identity: Identity,
        path: MetadataPath,
    ) -> Result<MetadataProof, u32> {
        let proof = self.result_proof(storage, identity, Intent::Metadata { path })?;
        Ok(MetadataProof {
            target: proof.target.ok_or(NO_ENTRY)?,
            identity,
            epoch: self.epoch,
            path,
        })
    }
    /// Commit must supply the same operation intent captured at admission.
    pub fn result_proof(
        &self,
        storage: &Storage<'_>,
        identity: Identity,
        intent: Intent,
    ) -> Result<ResultProof<'_>, u32> {
        if self.epoch != storage.state.epoch || self.identity != identity || self.intent != intent {
            return Err(STALE_PROOF);
        }
        storage.node(self.base)?;
        let parent = self.edge_parent.or(self.result).ok_or(STALE_PROOF)?;
        storage.node(parent)?;
        if let Some(result) = self.result {
            storage.node(result)?;
        } else if !self.missing
            || self.edge_bucket != NONE
                && !storage.name_unchanged(
                    self.edge_parent.ok_or(STALE_PROOF)?,
                    self.edge_bucket,
                    self.edge_stamp,
                    self.edge_name_gen,
                )?
        {
            // Either retained count proves that the name is still absent.
            return Err(STALE_PROOF);
        }
        Ok(ResultProof {
            parent,
            leaf: &self.path[self.edge_start..self.edge_end],
            target: self.result,
            trailing_slash: self.path[self.length - 1] == b'/',
        })
    }
    pub fn proof(&self, storage: &Storage<'_>, identity: Identity) -> Result<Token, u32> {
        if !matches!(self.intent, Intent::Lookup { .. }) {
            return Err(proto_fs::PERMISSION);
        }
        if self.epoch != storage.state.epoch || self.identity != identity {
            return Err(STALE_PROOF);
        }
        let token = self.result.ok_or(STALE_PROOF)?;
        storage.node(token)?;
        storage.node(self.base)?;
        Ok(token)
    }
    pub fn release(mut self, storage: &mut Storage<'_>) {
        if self.retired {
            return;
        }
        if let Some(result) = self.result.take() {
            let _ = storage.unpin(result, Pin::Pending);
        }
        if let Some(parent) = self.edge_parent.take() {
            let _ = storage.unpin(parent, Pin::Pending);
        }
        let _ = storage.unpin(self.base, Pin::Pending);
    }
}
