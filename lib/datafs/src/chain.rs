// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The metadata pairs of the directories along a path (issue #749).
//!
//! A walk of a path from the root reads about two blocks for each component when the cache of
//! metadata blocks is cold, so a path 240 deep costs 480 reads, more than one step of the worker may
//! read (`reads::READS_CEILING`). The worker walks such a path in steps (`Server::prewalk`), each
//! under a budget of reads, and keeps what it found here: a chain holds the path it was made for and
//! the pair of every directory of it that a walk has entered. The path calls of `Fs` then give
//! littlefs a hint, the pair of the deepest directory of their own path that the chain knows, and the
//! walk begins there, so a call that follows a stepped walk reads a component or two.
//!
//! A pair belongs to the directory at its place in the path, so a chain is right for as long as no
//! directory on it is removed or moved: `Fs::remove` and `Fs::rename` cut every chain at the path
//! they name, and a mount, a format or an error of a call that changes the volume drops them all.

use crate::fs::PATH_MAX;

/// The directories a chain may know: the root and a component for each two bytes of a path.
pub const CHAIN_MAX: usize = PATH_MAX.div_ceil(2) + 1;

/// The components of a canonical path: `/` has none, `/a/b` has two.
pub fn components(path: &[u8]) -> usize {
    if path == b"/" {
        0
    } else {
        path.iter().filter(|&&b| b == b'/').count()
    }
}

/// The bytes of `path` that hold its first `depth` components (`/a/b` for 2): the prefix a hint
/// names. `None` for a depth that the path does not have.
pub fn prefix_len(path: &[u8], depth: usize) -> Option<usize> {
    if depth == 0 {
        return Some(0);
    }
    let mut seen = 0;
    for (i, b) in path.iter().enumerate() {
        if *b == b'/' {
            if seen == depth {
                return Some(i);
            }
            seen += 1;
        }
    }
    (seen == depth).then_some(path.len())
}

/// The path of `path` without its last `cut` components (`/a/b/c` cut by 2 is `/a`); `/` when
/// nothing is left.
pub fn without_last(path: &[u8], cut: usize) -> &[u8] {
    let keep = components(path).saturating_sub(cut);
    if keep == 0 {
        b"/"
    } else {
        &path[..prefix_len(path, keep).unwrap_or(path.len())]
    }
}

/// How many leading components `a` and `b` share.
pub fn common_depth(a: &[u8], b: &[u8]) -> usize {
    let (mut depth, mut i) = (0, 0);
    while i < a.len() && i < b.len() && a[i] == b[i] {
        i += 1;
        if i == a.len() || i == b.len() || a[i] == b'/' || b[i] == b'/' {
            // A whole component matched when both end here or both go on with a slash.
            let a_end = i == a.len() || a[i] == b'/';
            let b_end = i == b.len() || b[i] == b'/';
            if a_end && b_end {
                depth += 1;
            } else {
                break;
            }
        }
    }
    depth
}

/// The pairs of the directories of a path that a walk has entered.
#[derive(Clone)]
pub struct Chain {
    path: [u8; PATH_MAX],
    len: usize,
    /// The directories at depth `0..known` have their pair in `pairs`.
    known: usize,
    pairs: [[u32; 2]; CHAIN_MAX],
}

impl Chain {
    pub const EMPTY: Chain = Chain {
        path: [0; PATH_MAX],
        len: 0,
        known: 0,
        pairs: [[0; 2]; CHAIN_MAX],
    };

    pub fn path(&self) -> &[u8] {
        &self.path[..self.len]
    }

    pub fn known(&self) -> usize {
        self.known
    }

    /// The pair of the directory at `depth`, when the chain knows it.
    pub fn pair(&self, depth: usize) -> Option<[u32; 2]> {
        (depth < self.known).then(|| self.pairs[depth])
    }

    /// The chain forgets everything.
    pub fn clear(&mut self) {
        self.len = 0;
        self.known = 0;
    }

    /// The chain is made for `path`: what it knew of another path is kept as far as the two agree.
    pub fn aim(&mut self, path: &[u8]) {
        let path = &path[..path.len().min(PATH_MAX)];
        let agree = common_depth(self.path(), path);
        self.known = self.known.min(agree + 1);
        if self.known <= 1 {
            // Only the root is known: nothing to begin at.
            self.known = 0;
        }
        self.path[..path.len()].copy_from_slice(path);
        self.len = path.len();
    }

    /// A walk entered directories of the chain's path: `pairs[2 * depth]` and the next word are the
    /// pair of the directory at `depth`, the sentinel `u32::MAX` for a depth the walk did not enter
    /// (a walk that began at a hint does not enter the depths above it). What the chain knew stays
    /// known; the depths the walk entered are known too when they join what was known, as they do
    /// when it began at a directory the chain knew.
    pub fn learn(&mut self, pairs: &[u32]) {
        for depth in 0..CHAIN_MAX.min(pairs.len() / 2) {
            if pairs[2 * depth] == u32::MAX {
                continue;
            }
            self.pairs[depth] = [pairs[2 * depth], pairs[2 * depth + 1]];
            if depth <= self.known {
                self.known = self.known.max(depth + 1);
            }
        }
    }

    /// The pair of the directory at `depth`, learned from outside the walk (the directory a walk of
    /// the whole path ended in).
    pub fn put(&mut self, depth: usize, pair: [u32; 2]) {
        if depth < CHAIN_MAX {
            self.pairs[depth] = pair;
            if depth <= self.known {
                self.known = self.known.max(depth + 1);
            }
        }
    }

    /// The directory at `path`, and what is under it, is gone or moved: the chain keeps the
    /// directories above it.
    pub fn cut(&mut self, path: &[u8]) {
        let depth = components(path);
        let agree = common_depth(self.path(), path);
        if agree == depth && depth > 0 && self.known > depth {
            self.known = depth;
        }
    }

    /// The deepest directory of `path` this chain knows, at most `max_depth` deep: its depth and
    /// pair. Depths 0 (the root) and `known` or more give nothing.
    pub fn hint(&self, path: &[u8], max_depth: usize) -> Option<(usize, [u32; 2])> {
        let agree = common_depth(self.path(), path);
        let depth = agree.min(self.known.saturating_sub(1)).min(max_depth);
        (depth >= 1).then(|| (depth, self.pairs[depth]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn components_and_prefixes_of_a_path() {
        assert_eq!(components(b"/"), 0);
        assert_eq!(components(b"/a"), 1);
        assert_eq!(components(b"/a/bb/c"), 3);
        assert_eq!(prefix_len(b"/a/bb/c", 0), Some(0));
        assert_eq!(prefix_len(b"/a/bb/c", 1), Some(2));
        assert_eq!(prefix_len(b"/a/bb/c", 2), Some(5));
        assert_eq!(prefix_len(b"/a/bb/c", 3), Some(7));
        assert_eq!(prefix_len(b"/a/bb/c", 4), None);
        assert_eq!(without_last(b"/a/bb/c", 1), b"/a/bb");
        assert_eq!(without_last(b"/a/bb/c", 2), b"/a");
        assert_eq!(without_last(b"/a/bb/c", 3), b"/");
        assert_eq!(without_last(b"/a", 5), b"/");
    }

    #[test]
    fn two_paths_share_whole_components_only() {
        assert_eq!(common_depth(b"/a/b/c", b"/a/b/d"), 2);
        assert_eq!(common_depth(b"/a/b", b"/a/bb"), 1);
        assert_eq!(common_depth(b"/a/b", b"/a/b/c"), 2);
        assert_eq!(common_depth(b"/a/b/c", b"/a/b"), 2);
        assert_eq!(common_depth(b"/x", b"/y"), 0);
        assert_eq!(common_depth(b"/", b"/a"), 0);
        assert_eq!(common_depth(b"/a", b"/a"), 1);
    }

    #[test]
    fn a_chain_gives_the_deepest_known_directory_of_a_path_and_is_cut_by_a_removal() {
        let mut c = Chain::EMPTY;
        c.aim(b"/a/b/c/d");
        // The walk entered the root and the directories at depth 1 and 2.
        let mut pairs = [u32::MAX; 2 * 8];
        for d in 0..3 {
            pairs[2 * d] = 10 + d as u32;
            pairs[2 * d + 1] = 20 + d as u32;
        }
        c.learn(&pairs);
        assert_eq!(c.known(), 3);
        assert_eq!(c.hint(b"/a/b/c/d/e", 9), Some((2, [12, 22])));
        assert_eq!(c.hint(b"/a/b/c/d/e", 1), Some((1, [11, 21])));
        assert_eq!(c.hint(b"/a/x/y", 9), Some((1, [11, 21])));
        assert_eq!(c.hint(b"/z/b", 9), None);
        assert_eq!(c.hint(b"/a", 9), Some((1, [11, 21])));
        // The directory at /a/b goes: only /a stays known.
        c.cut(b"/a/b");
        assert_eq!(c.known(), 2);
        assert_eq!(c.hint(b"/a/b/c/d/e", 9), Some((1, [11, 21])));
        // A directory off the chain changes nothing.
        c.cut(b"/q");
        assert_eq!(c.known(), 2);
    }

    #[test]
    fn a_walk_that_began_at_a_known_directory_joins_what_the_chain_knew_and_a_gap_is_not_known() {
        let mut c = Chain::EMPTY;
        c.aim(b"/a/b/c/d/e/f");
        let mut pairs = [u32::MAX; 2 * 8];
        for d in 0..3 {
            pairs[2 * d] = d as u32;
            pairs[2 * d + 1] = 100 + d as u32;
        }
        c.learn(&pairs);
        assert_eq!(c.known(), 3);
        // The next walk began at depth 2 and entered depths 2 to 4.
        let mut next = [u32::MAX; 2 * 8];
        for d in 2..5 {
            next[2 * d] = 10 + d as u32;
            next[2 * d + 1] = 110 + d as u32;
        }
        c.learn(&next);
        assert_eq!(c.known(), 5);
        assert_eq!(c.pair(1), Some([1, 101]));
        assert_eq!(c.pair(2), Some([12, 112]));
        assert_eq!(c.pair(4), Some([14, 114]));
        // A walk that began beyond what the chain knew leaves a gap: those depths are not known.
        let mut far = [u32::MAX; 2 * 8];
        far[2 * 7] = 7;
        far[2 * 7 + 1] = 7;
        c.learn(&far);
        assert_eq!(c.known(), 5);
        assert_eq!(c.pair(7), None);
    }

    #[test]
    fn a_chain_aimed_at_another_path_keeps_the_directories_the_two_share() {
        let mut c = Chain::EMPTY;
        c.aim(b"/a/b/c");
        let mut pairs = [u32::MAX; 2 * 8];
        for d in 0..4 {
            pairs[2 * d] = d as u32;
            pairs[2 * d + 1] = 100 + d as u32;
        }
        c.learn(&pairs);
        assert_eq!(c.known(), 4);
        c.aim(b"/a/b/x/y");
        assert_eq!(c.known(), 3);
        assert_eq!(c.hint(b"/a/b/x/y", 9), Some((2, [2, 102])));
        c.aim(b"/z");
        assert_eq!(c.known(), 0);
        assert_eq!(c.hint(b"/z/q", 9), None);
    }
}
