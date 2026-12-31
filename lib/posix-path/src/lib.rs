// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Byte-oriented path state for the current single-process POSIX port.
//! Dot components and links are resolved by the RAM inode service.

#![no_std]

pub const MAX_PATH: usize = proto_fs::MAX_PATH;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathError {
    Empty,
    TooLong,
    Invalid,
}

/// The simplest form of the absolute path `from`: the empty and `.` parts
/// dropped and each `..` taking the part before it (the root has none), a
/// slash at the end kept. The length of the form in `out`; `from` is no
/// longer than MAX_PATH.
pub fn simplify(from: &[u8], out: &mut [u8; MAX_PATH + 1]) -> usize {
    out[0] = b'/';
    let mut length = 1;
    for part in from.split(|&byte| byte == b'/') {
        match part {
            b"" | b"." => {}
            b".." => {
                let mut at = length;
                while at > 1 && out[at - 1] != b'/' {
                    at -= 1;
                }
                length = (at - 1).max(1);
            }
            _ => {
                if length > 1 {
                    out[length] = b'/';
                    length += 1;
                }
                out[length..length + part.len()].copy_from_slice(part);
                length += part.len();
            }
        }
    }
    if from.last() == Some(&b'/') && length > 1 {
        out[length] = b'/';
        length += 1;
    }
    out[length] = 0;
    length
}

/// The longest pathname a call of the C library takes, without its terminator ({PATH_MAX} 4096).
/// The services take 511 bytes (`MAX_PATH`); `shorten` brings a longer pathname down to that.
pub const PATHNAME_MAX: usize = 4095;
/// The longest component of a pathname ({NAME_MAX}).
pub const NAME_MAX: usize = 255;
/// ENAMETOOLONG, the one error `shorten` makes itself.
pub const NAME_TOO_LONG: i32 = 36;
/// ENOENT, for an empty pathname.
pub const NO_ENTRY: i32 = 2;

/// The call that makes the canonical path of a directory: the path of the directory, the buffer for
/// the answer, the length of the answer or the errno.
pub type Directory<'a> = dyn FnMut(&[u8], &mut [u8; MAX_PATH + 1]) -> Result<usize, i32> + 'a;

/// Where a relative pathname starts: a canonical absolute directory, or the directory of an open
/// descriptor, which the service reaches by a relative path of its own (the first piece is asked
/// of it as a relative text, so the walk starts from the open directory and not from a string).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Start<'a> {
    Directory(&'a [u8]),
    Descriptor,
}

/// The path `shorten` made: its length in `out`, and whether it is absolute. A relative one is the
/// last component alone, to be used against the descriptor of `Start::Descriptor` as it is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Short {
    pub length: usize,
    pub absolute: bool,
}

/// A pathname of up to `PATHNAME_MAX` bytes as a path of up to `MAX_PATH` bytes that names the same
/// object (the canonical directory of everything before the last component, the last component
/// as written, and its slash if it had one). `start` says where a relative pathname starts.
/// `directory(path, out)` makes the canonical path of the directory `path` (at most `MAX_PATH`
/// bytes with no link in it) in `out` and returns its length, or the errno of the walk of the
/// service (ENOENT, ENOTDIR, EACCES, ELOOP, ENAMETOOLONG); for `Start::Descriptor` the first
/// `path` it gets is relative, to the open directory.
///
/// The last component is left alone, so `O_NOFOLLOW`, `O_EXCL`, `lstat`, `unlink` and `rename` keep
/// their meaning, and a last `.` or `..` reaches the call as written. The directory is resolved in
/// pieces that fit the room: each `..` ends a piece, and a piece that the service refuses as too
/// long is resolved again one component at a time (a link text may take the whole room).
/// Each component is looked up at most twice. A pathname against a descriptor that has nothing to
/// resolve (dots and slashes only before the last component) comes back relative, with no lookup.
/// The errors are ENAMETOOLONG for a pathname over `PATHNAME_MAX`, a component over `NAME_MAX`,
/// one component that does not fit below its directory and a result over `MAX_PATH`, and those of
/// `directory`.
#[cold]
#[inline(never)]
pub fn shorten(
    start: Start<'_>,
    path: &[u8],
    directory: &mut Directory<'_>,
    out: &mut [u8; MAX_PATH + 1],
) -> Result<Short, i32> {
    if path.is_empty() {
        return Err(NO_ENTRY);
    }
    if path.len() > PATHNAME_MAX || path.split(|&b| b == b'/').any(|c| c.len() > NAME_MAX) {
        return Err(NAME_TOO_LONG);
    }
    let trimmed_end = path.iter().rposition(|&b| b != b'/').map_or(0, |at| at + 1);
    if trimmed_end == 0 {
        out[0] = b'/';
        return Ok(Short {
            length: 1,
            absolute: true,
        });
    }
    let slash = trimmed_end < path.len();
    let trimmed = &path[..trimmed_end];
    let split = trimmed.iter().rposition(|&b| b == b'/');
    let (prefix, last) = match split {
        Some(at) => (&trimmed[..at], &trimmed[at + 1..]),
        None => (&trimmed[..0], trimmed),
    };
    // `here` is the canonical directory reached; length 0 means none yet (the open directory of a
    // descriptor, which only the service knows).
    let mut here = [0u8; MAX_PATH + 1];
    let mut here_len;
    if path[0] == b'/' {
        here[0] = b'/';
        here_len = 1;
    } else {
        match start {
            Start::Directory(start) => {
                if start.is_empty() || start[0] != b'/' || start.len() > MAX_PATH {
                    return Err(NAME_TOO_LONG);
                }
                here[..start.len()].copy_from_slice(start);
                here_len = start.len();
            }
            Start::Descriptor => here_len = 0,
        }
    }
    // The components gathered and not yet resolved: `piece` is their text, joined by slashes.
    let mut piece = [0u8; MAX_PATH + 1];
    let mut piece_len = 0;
    for component in prefix.split(|&b| b == b'/') {
        if component.is_empty() || component == b"." {
            continue;
        }
        if component == b".." && cfg!(feature = "break-long-dotdot") && here_len > 0 {
            // The break: the last name of the text goes, links or not.
            if let Some(at) = piece[..piece_len].iter().rposition(|&b| b == b'/') {
                piece_len = at;
            } else if piece_len > 0 {
                piece_len = 0;
            } else {
                here_len = parent(&here, here_len);
            }
            continue;
        }
        if component == b".." {
            flush(&mut here, &mut here_len, &piece[..piece_len], directory)?;
            piece_len = 0;
            if here_len == 0 {
                // Nothing is known of the open directory: the service names its parent.
                resolve_relative(&mut here, &mut here_len, b"..", directory)?;
            } else {
                here_len = parent(&here, here_len);
            }
            continue;
        }
        // The text of `here`, a slash, the piece, a slash and the component must fit.
        let joined = room(here_len) + piece_len + usize::from(piece_len > 0) + component.len();
        if joined > MAX_PATH {
            if piece_len == 0 {
                // One component below the directory that does not fit.
                return Err(NAME_TOO_LONG);
            }
            flush(&mut here, &mut here_len, &piece[..piece_len], directory)?;
            piece_len = 0;
            if room(here_len) + component.len() > MAX_PATH {
                return Err(NAME_TOO_LONG);
            }
        }
        if piece_len > 0 {
            piece[piece_len] = b'/';
            piece_len += 1;
        }
        piece[piece_len..piece_len + component.len()].copy_from_slice(component);
        piece_len += component.len();
    }
    flush(&mut here, &mut here_len, &piece[..piece_len], directory)?;
    if here_len == 0 {
        // Nothing to resolve: the last component against the descriptor, as it is.
        let total = last.len() + usize::from(slash);
        out[..last.len()].copy_from_slice(last);
        if slash {
            out[total - 1] = b'/';
        }
        return Ok(Short {
            length: total,
            absolute: false,
        });
    }
    let base = if here_len == 1 { 0 } else { here_len };
    let total = base + 1 + last.len() + usize::from(slash);
    if total > MAX_PATH {
        return Err(NAME_TOO_LONG);
    }
    out[..base].copy_from_slice(&here[..base]);
    out[base] = b'/';
    out[base + 1..base + 1 + last.len()].copy_from_slice(last);
    if slash {
        out[total - 1] = b'/';
    }
    Ok(Short {
        length: total,
        absolute: true,
    })
}

/// The bytes before a piece: the directory reached and a slash (the root has no text of its own;
/// the open directory of a descriptor none and no slash).
fn room(here_len: usize) -> usize {
    match here_len {
        0 => 0,
        1 => 1,
        n => n + 1,
    }
}

/// The length of the canonical directory without its last name (the root has none).
fn parent(path: &[u8], length: usize) -> usize {
    let mut at = length;
    while at > 1 && path[at - 1] != b'/' {
        at -= 1;
    }
    (at - 1).max(1)
}

/// Asks for the canonical path of the relative `text` against the open directory.
fn resolve_relative(
    here: &mut [u8; MAX_PATH + 1],
    here_len: &mut usize,
    text: &[u8],
    directory: &mut Directory<'_>,
) -> Result<(), i32> {
    let mut answer = [0u8; MAX_PATH + 1];
    let found = directory(text, &mut answer)?;
    here[..found].copy_from_slice(&answer[..found]);
    *here_len = found;
    Ok(())
}

/// Resolves the gathered `piece` below `here`: `here` becomes the canonical directory. A piece of
/// several components that the service refuses as too long goes again one component at a time.
fn flush(
    here: &mut [u8; MAX_PATH + 1],
    here_len: &mut usize,
    piece: &[u8],
    directory: &mut Directory<'_>,
) -> Result<(), i32> {
    if piece.is_empty() {
        return Ok(());
    }
    let mut asked = [0u8; MAX_PATH + 1];
    let mut answer = [0u8; MAX_PATH + 1];
    let once = |here: &[u8], text: &[u8], asked: &mut [u8; MAX_PATH + 1]| {
        let length = room(here.len()) + text.len();
        if length > MAX_PATH {
            return Err(NAME_TOO_LONG);
        }
        let base = length - text.len();
        if here.len() > 1 {
            asked[..here.len()].copy_from_slice(here);
        }
        if !here.is_empty() {
            asked[base - 1] = b'/';
        }
        asked[base..length].copy_from_slice(text);
        Ok(length)
    };
    let length = once(&here[..*here_len], piece, &mut asked)?;
    match directory(&asked[..length], &mut answer) {
        Ok(found) => {
            here[..found].copy_from_slice(&answer[..found]);
            *here_len = found;
            Ok(())
        }
        Err(NAME_TOO_LONG) if piece.contains(&b'/') => {
            for component in piece.split(|&b| b == b'/') {
                let length = once(&here[..*here_len], component, &mut asked)?;
                let found = directory(&asked[..length], &mut answer)?;
                here[..found].copy_from_slice(&answer[..found]);
                *here_len = found;
            }
            Ok(())
        }
        Err(error) => Err(error),
    }
}

pub struct PathState {
    cwd: [u8; MAX_PATH + 1],
    length: usize,
}

impl Default for PathState {
    fn default() -> Self {
        Self::new()
    }
}

impl PathState {
    pub const fn new() -> Self {
        let mut cwd = [0; MAX_PATH + 1];
        cwd[0] = b'/';
        Self { cwd, length: 1 }
    }

    pub fn cwd(&self) -> &[u8] {
        &self.cwd[..self.length]
    }

    pub fn resolve(&self, path: &[u8], out: &mut [u8; MAX_PATH + 1]) -> Result<usize, PathError> {
        if path.is_empty() {
            return Err(PathError::Empty);
        }
        if path.contains(&0) {
            return Err(PathError::Invalid);
        }
        let prefix = if path[0] == b'/' { 0 } else { self.length };
        let separator = usize::from(prefix > 0 && self.cwd[prefix - 1] != b'/');
        let used = prefix + separator + path.len();
        if used > MAX_PATH {
            return Err(PathError::TooLong);
        }
        out[..prefix].copy_from_slice(&self.cwd[..prefix]);
        if separator != 0 {
            out[prefix] = b'/';
        }
        out[prefix + separator..used].copy_from_slice(path);
        out[used] = 0;
        Ok(used)
    }

    /// Set a directory after its existence and type have been checked.
    pub fn set_cwd(&mut self, path: &[u8]) -> Result<(), PathError> {
        let mut resolved = [0; MAX_PATH + 1];
        let length = self.resolve(path, &mut resolved)?;
        self.cwd[..=length].copy_from_slice(&resolved[..=length]);
        self.length = length;
        Ok(())
    }
}

/// An absolute `path` whose `..` leads out of a directory of `/proc`: the directory it comes to
/// and what is left of the path, else None. The directories of `/proc` (`/proc/<pid>`, its `task`
/// and `task/<tid>`) are made by the layer and have no links, and no file service has them, so a
/// `..` in one of them is the parent by the text, whether or not the process lives. The walk ends
/// at `/`, and at any other name: the rest is the services'. A path that leaves `/proc` and enters
/// a directory of a process again is not followed there.
pub fn past_proc(path: &[u8]) -> Option<(&'static [u8], &[u8])> {
    let mut rest = path.strip_prefix(b"/proc/")?;
    // How far below `/proc` the walk stands, and whether a `..` was taken.
    let mut depth = 0u32;
    let mut popped = false;
    while !rest.is_empty() {
        let at = rest.iter().position(|&b| b == b'/').unwrap_or(rest.len());
        let (name, after) = (&rest[..at], &rest[(at + 1).min(rest.len())..]);
        let number = !name.is_empty() && name.iter().all(u8::is_ascii_digit);
        match name {
            b"" | b"." => {}
            b".." if depth == 0 => return Some((b"/", after)),
            b".." => {
                depth -= 1;
                popped = true;
            }
            b"task" if depth == 1 => depth = 2,
            _ if number && (depth == 0 || depth == 2) => depth += 1,
            _ => return (popped && depth == 0).then_some((&b"/proc"[..], rest)),
        }
        rest = after;
    }
    (popped && depth == 0).then_some((&b"/proc"[..], rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dot_dot_leads_out_of_a_directory_of_proc_by_the_text() {
        let ok = |base: &'static str, rest: &'static str| Some((base.as_bytes(), rest.as_bytes()));
        assert_eq!(past_proc(b"/proc/1/.."), ok("/proc", ""));
        assert_eq!(past_proc(b"/proc/1/../mounts"), ok("/proc", "mounts"));
        assert_eq!(past_proc(b"/proc/1/./..//../etc/x/"), ok("/", "etc/x/"));
        assert_eq!(
            past_proc(b"/proc/1/../../etc/passwd"),
            ok("/", "etc/passwd")
        );
        assert_eq!(past_proc(b"/proc/1/../1/.."), ok("/proc", ""));
        assert_eq!(past_proc(b"/proc/1/task/1/../.."), None);
        assert_eq!(past_proc(b"/proc/1/task/1/../../.."), ok("/proc", ""));
        assert_eq!(past_proc(b"/proc/1/../../.."), ok("/", ".."));
        assert_eq!(past_proc(b"/proc/.."), ok("/", ""));
        // A name that is no directory of `/proc` ends the walk.
        assert_eq!(past_proc(b"/proc/1/stat/.."), None);
        assert_eq!(past_proc(b"/proc/1/task/.."), None);
        assert_eq!(past_proc(b"/proc/mounts/.."), None);
        assert_eq!(past_proc(b"/proc/1/stat"), None);
        assert_eq!(past_proc(b"/proc/1"), None);
        assert_eq!(past_proc(b"/process/1/.."), None);
        assert_eq!(past_proc(b"/tmp/1/.."), None);
    }
    fn simple(path: &[u8]) -> ([u8; MAX_PATH + 1], usize) {
        let mut out = [0; MAX_PATH + 1];
        let length = simplify(path, &mut out);
        (out, length)
    }

    macro_rules! assert_simple {
        ($path:expr, $want:expr) => {{
            let (out, length) = simple($path);
            assert_eq!(&out[..length], $want);
        }};
    }

    #[test]
    fn simplify_applies_dots_slashes_and_parents() {
        assert_simple!(b"/proc/1", b"/proc/1");
        assert_simple!(b"/./proc//1/", b"/proc/1/");
        assert_simple!(b"/etc/../proc/uptime", b"/proc/uptime");
        assert_simple!(b"/a/b/../../proc", b"/proc");
        assert_simple!(b"/../../proc/1", b"/proc/1");
        assert_simple!(b"/", b"/");
        assert_simple!(b"/a/..", b"/");
        assert_simple!(b"/a/../", b"/");
    }

    fn resolved(state: &PathState, path: &[u8]) -> Result<([u8; MAX_PATH + 1], usize), PathError> {
        let mut out = [0; MAX_PATH + 1];
        let length = state.resolve(path, &mut out)?;
        Ok((out, length))
    }

    #[test]
    fn relative_paths_follow_the_current_directory() {
        let mut state = PathState::new();
        state.set_cwd(b"/etc").unwrap();
        let (out, n) = resolved(&state, b"./motd").unwrap();
        assert_eq!(&out[..n], b"/etc/./motd");
        assert_eq!(out[n], 0);
        let (out, n) = resolved(&state, b"../tmp//probe").unwrap();
        assert_eq!(&out[..n], b"/etc/../tmp//probe");
        assert_eq!(state.cwd(), b"/etc");
    }

    #[test]
    fn root_and_parent_segments_stay_within_root() {
        let mut state = PathState::new();
        state.set_cwd(b"/tmp").unwrap();
        for path in [
            b"/".as_slice(),
            b"../../".as_slice(),
            b"/etc/../".as_slice(),
        ] {
            let (out, n) = resolved(&state, path).unwrap();
            assert_eq!(
                &out[..n],
                if path[0] == b'/' {
                    path
                } else {
                    b"/tmp/../../"
                }
            );
        }
    }

    #[test]
    fn rejects_empty_nul_and_overlong_paths() {
        let state = PathState::new();
        let mut out = [0; MAX_PATH + 1];
        assert_eq!(state.resolve(b"", &mut out), Err(PathError::Empty));
        assert_eq!(state.resolve(b"/a\0b", &mut out), Err(PathError::Invalid));
        assert_eq!(
            state.resolve(&[b'a'; MAX_PATH], &mut out),
            Err(PathError::TooLong)
        );
        let length = state.resolve(&[b'a'; MAX_PATH - 1], &mut out).unwrap();
        assert_eq!(length, MAX_PATH);
        assert_eq!(out[length], 0);
    }

    #[test]
    fn preserves_filename_bytes_outside_utf8() {
        let state = PathState::new();
        let (out, n) = resolved(&state, b"/\xff").unwrap();
        assert_eq!(&out[..n], b"/\xff");
    }
}

#[cfg(test)]
mod shorten_tests {
    extern crate std;
    use super::*;
    use std::collections::BTreeMap;
    use std::string::{String, ToString};
    use std::vec::Vec;

    enum Node {
        Dir { closed: bool },
        Link(String),
        File,
    }

    /// A small tree and the walk of a service over it: canonical paths of at most MAX_PATH bytes,
    /// links expanded, `..` physical, ENAMETOOLONG for a working path over MAX_PATH.
    struct Model {
        nodes: BTreeMap<String, Node>,
        lookups: usize,
    }

    impl Model {
        fn new() -> Self {
            let mut nodes = BTreeMap::new();
            nodes.insert("/".to_string(), Node::Dir { closed: false });
            Model { nodes, lookups: 0 }
        }
        fn dir(&mut self, path: &str) {
            self.nodes
                .insert(path.to_string(), Node::Dir { closed: false });
        }
        fn closed(&mut self, path: &str) {
            self.nodes
                .insert(path.to_string(), Node::Dir { closed: true });
        }
        fn link(&mut self, path: &str, text: &str) {
            self.nodes
                .insert(path.to_string(), Node::Link(text.to_string()));
        }
        fn file(&mut self, path: &str) {
            self.nodes.insert(path.to_string(), Node::File);
        }
        /// The canonical path of the directory `text`, as the service answers a walk.
        fn canon(&mut self, text: &[u8]) -> Result<String, i32> {
            self.lookups += 1;
            if text.len() > MAX_PATH {
                return Err(NAME_TOO_LONG);
            }
            let mut work: Vec<String> = text
                .split(|&b| b == b'/')
                .rev()
                .map(|c| String::from_utf8(c.to_vec()).unwrap())
                .collect();
            let mut here = String::from("/");
            let mut links = 0;
            while let Some(part) = work.pop() {
                if part.is_empty() || part == "." {
                    continue;
                }
                if part == ".." {
                    let cut = here.rfind('/').unwrap();
                    here.truncate(cut.max(1));
                    continue;
                }
                let next = if here == "/" {
                    std::format!("/{part}")
                } else {
                    std::format!("{here}/{part}")
                };
                match self.nodes.get(&next) {
                    None => return Err(2),
                    Some(Node::File) => return Err(20),
                    Some(Node::Dir { closed }) => {
                        if *closed {
                            // The walk searches it only to go on.
                            if !work.iter().all(|c| c.is_empty() || c == ".") {
                                return Err(13);
                            }
                        }
                        here = next;
                    }
                    Some(Node::Link(target)) => {
                        links += 1;
                        if links > 32 {
                            return Err(40);
                        }
                        let rest: usize = work.iter().map(|c| c.len() + 1).sum();
                        if target.len() + rest > MAX_PATH {
                            return Err(NAME_TOO_LONG);
                        }
                        if target.starts_with('/') {
                            here = String::from("/");
                        }
                        for c in target.split('/').rev() {
                            work.push(c.to_string());
                        }
                    }
                }
            }
            if here.len() > MAX_PATH {
                return Err(NAME_TOO_LONG);
            }
            Ok(here)
        }
    }

    fn run(model: &mut Model, start: &str, path: &[u8]) -> Result<String, i32> {
        let mut out = [0u8; MAX_PATH + 1];
        let mut callback = |text: &[u8], answer: &mut [u8; MAX_PATH + 1]| {
            let found = model.canon(text)?;
            answer[..found.len()].copy_from_slice(found.as_bytes());
            Ok(found.len())
        };
        let short = shorten(
            Start::Directory(start.as_bytes()),
            path,
            &mut callback,
            &mut out,
        )?;
        assert!(short.absolute);
        Ok(String::from_utf8(out[..short.length].to_vec()).unwrap())
    }

    fn tree() -> Model {
        let mut m = Model::new();
        for d in ["/a", "/a/b", "/a/x", "/d", "/c"] {
            m.dir(d);
        }
        m.link("/l", "/a/b");
        m
    }

    #[test]
    fn dot_dot_after_a_link_is_the_physical_parent() {
        let mut m = tree();
        assert_eq!(run(&mut m, "/", b"l/../x/f"), Ok("/a/x/f".to_string()));
        assert_eq!(run(&mut m, "/a", b"b/../../d/f/"), Ok("/d/f/".to_string()));
        assert_eq!(run(&mut m, "/", b"/../../d/./f"), Ok("/d/f".to_string()));
        assert_eq!(run(&mut m, "/", b"///"), Ok("/".to_string()));
        assert_eq!(run(&mut m, "/", b"f"), Ok("/f".to_string()));
        // The last component is never resolved: a link, a dot and two dots stay as written.
        assert_eq!(run(&mut m, "/", b"a/l"), Ok("/a/l".to_string()));
        assert_eq!(run(&mut m, "/a", b"b/.."), Ok("/a/b/..".to_string()));
        assert_eq!(run(&mut m, "/", b"/d/."), Ok("/d/.".to_string()));
    }

    #[test]
    fn four_thousand_bytes_of_dots_name_a_short_object() {
        let mut m = tree();
        let mut path = std::vec![b'd', b'/'];
        while path.len() < 4000 {
            path.extend_from_slice(b"./");
        }
        path.push(b'f');
        assert!(path.len() >= 4000 && path.len() <= PATHNAME_MAX);
        assert_eq!(run(&mut m, "/", &path), Ok("/d/f".to_string()));
        // The most a pathname may take.
        let mut edge = std::vec![b'd', b'/'];
        while edge.len() < PATHNAME_MAX - 1 {
            edge.extend_from_slice(b"./");
        }
        edge.truncate(PATHNAME_MAX - 1);
        edge.push(b'f');
        assert_eq!(edge.len(), PATHNAME_MAX);
        assert_eq!(run(&mut m, "/", &edge), Ok("/d/f".to_string()));
    }

    #[test]
    fn too_long_a_pathname_or_component_is_refused_with_no_lookup() {
        let mut m = tree();
        let long = std::vec![b'/'; PATHNAME_MAX + 1];
        assert_eq!(run(&mut m, "/", &long), Err(NAME_TOO_LONG));
        let mut name = std::vec![b'a'; NAME_MAX + 1];
        assert_eq!(run(&mut m, "/", &name), Err(NAME_TOO_LONG));
        name.insert(0, b'/');
        name.extend_from_slice(b"/f");
        assert_eq!(run(&mut m, "/", &name), Err(NAME_TOO_LONG));
        // The last component too.
        let mut last = b"d/".to_vec();
        last.extend_from_slice(&std::vec![b'z'; NAME_MAX + 1]);
        assert_eq!(run(&mut m, "/", &last), Err(NAME_TOO_LONG));
        assert_eq!(m.lookups, 0);
        assert_eq!(run(&mut m, "/", b""), Err(NO_ENTRY));
    }

    #[test]
    fn two_thousand_components_cost_at_most_two_lookups_each() {
        let mut m = tree();
        let mut path = Vec::new();
        let mut components = 0;
        while path.len() < 3990 {
            path.extend_from_slice(b"a/../");
            components += 2;
        }
        path.push(b'f');
        assert!(components >= 1500);
        assert_eq!(run(&mut m, "/", &path), Ok("/f".to_string()));
        assert!(m.lookups <= 2 * components, "{} lookups", m.lookups);
        // 2,000 one-letter components in the first pieces.
        let mut m = tree();
        let mut path = Vec::new();
        for _ in 0..1000 {
            path.extend_from_slice(b"./");
        }
        path.extend_from_slice(b"a/b/../x/f");
        assert_eq!(run(&mut m, "/", &path), Ok("/a/x/f".to_string()));
        assert!(m.lookups <= 4);
    }

    #[test]
    fn a_link_text_of_four_hundred_bytes_followed_by_two_hundred_of_path_resolves() {
        let mut m = Model::new();
        m.dir("/n");
        m.dir("/n/m");
        // 400 bytes of text for "/n/m": dots in the middle.
        let mut text = String::from("/n/");
        while text.len() < 396 {
            text.push_str("./");
        }
        text.push('m');
        m.link("/k", &text);
        let mut below = String::from("/n/m");
        let mut path = b"k/".to_vec();
        for _ in 0..70 {
            below.push_str("/m");
            m.dir(&below);
            path.extend_from_slice(b"m/");
        }
        path.extend_from_slice(b"f");
        assert!(path.len() > 140);
        // As one piece, the walk of the service says too long (400 bytes of text and 140 of path);
        // one component at a time, "k" expands alone.
        let want = std::format!("{below}/f");
        assert_eq!(run(&mut m, "/", &path), Ok(want));
        assert!(m.lookups > 70 && m.lookups <= 2 * 71 + 1, "{}", m.lookups);
    }

    #[test]
    fn errors_of_the_walk_come_back_as_they_are() {
        let mut m = tree();
        m.closed("/c");
        m.file("/a/file");
        let mut long = b"nowhere/".to_vec();
        while long.len() < 800 {
            long.extend_from_slice(b"./");
        }
        long.extend_from_slice(b"f");
        assert_eq!(run(&mut m, "/", &long), Err(2));
        let mut closed = b"c/".to_vec();
        closed.extend_from_slice(b"sub/");
        while closed.len() < 700 {
            closed.extend_from_slice(b"./");
        }
        closed.extend_from_slice(b"f");
        assert_eq!(run(&mut m, "/", &closed), Err(13));
        assert_eq!(run(&mut m, "/", b"a/file/x/f"), Err(20));
    }

    #[test]
    fn a_working_directory_of_four_hundred_bytes_joins_with_a_long_relative_path() {
        let mut m = Model::new();
        let mut deep = String::new();
        for i in 0..4 {
            deep.push_str(&std::format!("/{}{i}", "w".repeat(95)));
            m.dir(&deep);
        }
        assert!(deep.len() > 380);
        let mut relative = Vec::new();
        for _ in 0..80 {
            relative.extend_from_slice(b"./");
        }
        relative.extend_from_slice(b"f");
        assert!(deep.len() + 1 + relative.len() > MAX_PATH);
        let want = std::format!("{deep}/f");
        assert_eq!(run(&mut m, &deep, &relative), Ok(want));
    }

    #[test]
    fn a_name_that_does_not_fit_below_its_directory_is_too_long() {
        let mut m = Model::new();
        let mut deep = String::new();
        for i in 0..3 {
            deep.push_str(&std::format!("/{}{i}", "w".repeat(160)));
            m.dir(&deep);
        }
        let mut path = b"x".repeat(200);
        path.extend_from_slice(b"/f");
        assert_eq!(run(&mut m, &deep, &path), Err(NAME_TOO_LONG));
        // The last component that makes the result pass 511.
        let name = "n".repeat(100);
        assert_eq!(run(&mut m, &deep, name.as_bytes()), Err(NAME_TOO_LONG));
    }

    /// A pathname against an open directory: the first piece is asked as a relative text, so the
    /// walk starts from the open directory and not from its path as a string.
    fn run_fd(
        model: &mut Model,
        fd_dir: &str,
        path: &[u8],
        asked: &mut Vec<String>,
    ) -> Result<(String, bool), i32> {
        let mut out = [0u8; MAX_PATH + 1];
        let mut callback = |text: &[u8], answer: &mut [u8; MAX_PATH + 1]| {
            asked.push(String::from_utf8(text.to_vec()).unwrap());
            let full = if text.first() == Some(&b'/') {
                text.to_vec()
            } else {
                let mut joined = fd_dir.as_bytes().to_vec();
                joined.push(b'/');
                joined.extend_from_slice(text);
                joined
            };
            let found = model.canon(&full)?;
            answer[..found.len()].copy_from_slice(found.as_bytes());
            Ok(found.len())
        };
        let short = shorten(Start::Descriptor, path, &mut callback, &mut out)?;
        Ok((
            String::from_utf8(out[..short.length].to_vec()).unwrap(),
            short.absolute,
        ))
    }

    #[test]
    fn a_pathname_against_a_descriptor_starts_from_the_open_directory() {
        let mut m = tree();
        m.dir("/a/b/x");
        m.dir("/a/b/y");
        let mut asked = Vec::new();
        // Dots and slashes before the last component: nothing to resolve, no lookup, relative.
        let mut padded = Vec::new();
        while padded.len() < 3000 {
            padded.extend_from_slice(b"./");
        }
        padded.extend_from_slice(b"name");
        assert_eq!(
            run_fd(&mut m, "/a/b", &padded, &mut asked),
            Ok(("name".to_string(), false))
        );
        assert!(asked.is_empty());
        // The first piece is relative to the descriptor.
        asked.clear();
        let mut path = b"x/../y/".to_vec();
        path.extend_from_slice(&padded);
        assert_eq!(
            run_fd(&mut m, "/a/b", &path, &mut asked),
            Ok(("/a/b/y/name".to_string(), true))
        );
        assert_eq!(asked[0], "x");
        // `..` first: the service names the parent of the open directory.
        asked.clear();
        assert_eq!(
            run_fd(&mut m, "/a/b", b"../x/f", &mut asked),
            Ok(("/a/x/f".to_string(), true))
        );
        assert_eq!(asked[0], "..");
        // An absolute pathname needs no descriptor.
        asked.clear();
        assert_eq!(
            run_fd(&mut m, "/a/b", b"/d/./f", &mut asked),
            Ok(("/d/f".to_string(), true))
        );
    }
}
