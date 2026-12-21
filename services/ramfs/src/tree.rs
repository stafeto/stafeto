// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The files of the boot image next to the fixed tree of the service: the
//! table `rootfs` (bootimg::rootfs) gives each its path, mode and owner,
//! and the file of the image its bytes, which the service reads where they
//! lie in the mapped image, without a copy. `Index` is the table of the
//! service's `.bss` (the parent, the children and the links of each entry,
//! built once at the start); `Tree` joins it with the image.

#[cfg(test)]
extern crate alloc;

use bootimg::BootImage;
use bootimg::rootfs::{ENTRIES_MAX, Entry, FILES_MAX, Rootfs};

/// The name of the image's file with the table.
pub const ROOTFS: &str = "rootfs";
/// The slot after the last entry stands for `/`.
const ROOT: usize = ENTRIES_MAX;
const NONE: u16 = u16::MAX;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The image has no file `rootfs`.
    Missing,
    /// The image or the table is not well formed.
    Image(bootimg::Error),
    Table(bootimg::rootfs::Error),
    /// An entry replaces fixed `/etc/motd` or lies at or under `/tmp`.
    Reserved(u32),
    /// A symbolic link whose target in the image is empty, longer than a
    /// path or holds a NUL.
    BadLink(u32),
}

/// What the service keeps of the table: for each entry (and `/`, in the
/// last slot) its parent, the place of its children among `kids`, the
/// entry whose inode it shares, and its link count.
pub struct Index {
    parent: [u16; ENTRIES_MAX + 1],
    first: [u16; ENTRIES_MAX + 1],
    count: [u16; ENTRIES_MAX + 1],
    kids: [u16; ENTRIES_MAX],
    canon: [u16; ENTRIES_MAX],
    links: [u16; ENTRIES_MAX + 1],
    /// Scratch of `fill`: the first entry of each file, and its entries.
    file_first: [u16; FILES_MAX],
    file_links: [u16; FILES_MAX],
}

impl Index {
    pub const fn new() -> Self {
        Self {
            parent: [NONE; ENTRIES_MAX + 1],
            first: [0; ENTRIES_MAX + 1],
            count: [0; ENTRIES_MAX + 1],
            kids: [0; ENTRIES_MAX],
            canon: [0; ENTRIES_MAX],
            links: [0; ENTRIES_MAX + 1],
            file_first: [NONE; FILES_MAX],
            file_links: [0; FILES_MAX],
        }
    }

    /// Fills the index for `table`, whose entries are in the ascending
    /// order of the paths: a parent comes before its children, and the
    /// children of one directory keep that order.
    #[inline(never)]
    fn fill(&mut self, table: &Rootfs<'_>) -> Result<(), Error> {
        let len = table.len();
        for n in 0..len {
            let entry = table.entry(n as u32);
            let reserved = |root: &str| {
                entry.path == root
                    || entry
                        .path
                        .strip_prefix(root)
                        .is_some_and(|rest| rest.starts_with('/'))
            };
            if reserved("/etc/motd")
                || reserved("/tmp")
                || (entry.path == "/etc" && !entry.is_directory())
            {
                return Err(Error::Reserved(n as u32));
            }
            let slash = entry.path.rfind('/').unwrap_or(0);
            let parent = match &entry.path[..slash] {
                "" => ROOT,
                path => table.find(path).expect("the table has every parent"),
            };
            self.parent[n] = if parent == ROOT { NONE } else { parent as u16 };
            self.count[parent] += 1;
        }
        // The children of each directory in one run of `kids`, in order.
        let mut next = 0;
        for slot in (0..len).chain([ROOT]) {
            self.first[slot] = next;
            next += self.count[slot];
            self.count[slot] = 0;
        }
        for n in 0..len {
            let slot = match self.parent[n] {
                NONE => ROOT,
                parent => usize::from(parent),
            };
            self.kids[usize::from(self.first[slot] + self.count[slot])] = n as u16;
            self.count[slot] += 1;
        }
        // Hard links: the first entry of a file gives the inode, and the
        // links of a file are the entries that name it; a directory has
        // `.` and its entry in its parent, and `..` of each directory in it.
        self.file_first.fill(NONE);
        self.file_links.fill(0);
        for n in 0..len {
            let entry = table.entry(n as u32);
            if entry.is_directory() {
                self.canon[n] = n as u16;
                self.links[n] = 2 + self.directories(table, n);
            } else if entry.is_symlink()
                || [
                    crate::NULL_DEVICE,
                    crate::ZERO_DEVICE,
                    crate::FULL_DEVICE,
                    crate::RANDOM_DEVICES[0],
                    crate::RANDOM_DEVICES[1],
                ]
                .contains(&entry.path)
            {
                self.canon[n] = n as u16;
                self.links[n] = 1;
            } else {
                let slot = &mut self.file_first[entry.file as usize];
                if *slot == NONE {
                    *slot = n as u16;
                }
                self.canon[n] = *slot;
                self.file_links[entry.file as usize] += 1;
            }
        }
        for n in 0..len {
            let entry = table.entry(n as u32);
            if !entry.is_directory()
                && !entry.is_symlink()
                && ![
                    crate::NULL_DEVICE,
                    crate::ZERO_DEVICE,
                    crate::FULL_DEVICE,
                    crate::RANDOM_DEVICES[0],
                    crate::RANDOM_DEVICES[1],
                ]
                .contains(&entry.path)
            {
                self.links[n] = self.file_links[entry.file as usize];
            }
        }
        self.links[ROOT] = self.directories(table, ROOT);
        Ok(())
    }

    /// The directories among the children of `slot`.
    fn directories(&self, table: &Rootfs<'_>, slot: usize) -> u16 {
        self.children(slot)
            .iter()
            .filter(|&&kid| table.entry(u32::from(kid)).is_directory())
            .count() as u16
    }

    fn children(&self, slot: usize) -> &[u16] {
        let first = usize::from(self.first[slot]);
        &self.kids[first..first + usize::from(self.count[slot])]
    }
}

impl Default for Index {
    fn default() -> Self {
        Self::new()
    }
}

/// The table and the image it names files of, with the index.
#[derive(Clone, Copy)]
pub struct Tree<'a> {
    image: BootImage<'a>,
    table: Rootfs<'a>,
    index: &'a Index,
}

/// Reads the table of `image` and fills `index` for it.
pub fn load<'a>(image: &'a [u8], index: &'a mut Index) -> Result<Tree<'a>, Error> {
    let image = BootImage::parse(image).map_err(Error::Image)?;
    let table = image
        .files()
        .find(|file| file.name == ROOTFS)
        .ok_or(Error::Missing)?;
    let table = Rootfs::parse(table.data, image.count()).map_err(Error::Table)?;
    index.fill(&table)?;
    let tree = Tree {
        image,
        table,
        index,
    };
    for n in 0..tree.len() {
        let target = tree.data(n);
        if tree.entry(n).is_symlink()
            && (target.is_empty()
                || target.len() > bootimg::rootfs::PATH_MAX
                || target.contains(&0))
        {
            return Err(Error::BadLink(u32::from(n)));
        }
    }
    Ok(tree)
}

impl<'a> Tree<'a> {
    pub fn find(&self, path: &str) -> Option<u16> {
        self.table.find(path).map(|n| n as u16)
    }

    /// The time of the build of the image in seconds since the epoch, which
    /// its files have as their times; 0 for none.
    pub fn time(&self) -> u64 {
        self.table.time()
    }

    /// The entries of the table.
    pub fn len(&self) -> u16 {
        self.table.len() as u16
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn entry(&self, n: u16) -> Entry<'a> {
        self.table.entry(u32::from(n))
    }

    /// The bytes of the file of entry `n`: the contents of a file, the
    /// target of a symbolic link; empty for a directory.
    pub fn data(&self, n: u16) -> &'a [u8] {
        let entry = self.entry(n);
        if entry.is_directory() {
            return &[];
        }
        self.image.file_at(entry.file).map_or(&[], |file| file.data)
    }

    /// The children of directory `n`, or of `/` for `None`, in the order
    /// of their paths.
    pub fn children(&self, n: Option<u16>) -> &'a [u16] {
        let slot = n.map_or(ROOT, usize::from);
        self.index.children(slot)
    }

    /// The directory that holds entry `n`; `None` for `/`.
    pub fn parent(&self, n: u16) -> Option<u16> {
        match self.index.parent[usize::from(n)] {
            NONE => None,
            parent => Some(parent),
        }
    }

    /// The entry whose number the inode of `n` is made of: the first hard
    /// link of its file.
    pub fn canonical(&self, n: u16) -> u16 {
        self.index.canon[usize::from(n)]
    }

    pub fn links(&self, n: u16) -> u16 {
        self.index.links[usize::from(n)]
    }

    /// The directories among the entries at `/`.
    pub fn root_links(&self) -> u16 {
        self.index.links[ROOT]
    }
}

/// An image of the files `init`, `a` (number 1, "alpha bytes"), `b` (2,
/// "beta") and, last, the table `rootfs` of `entries`, for the tests.
#[cfg(test)]
pub(crate) fn test_image(entries: &[Entry<'_>]) -> alloc::vec::Vec<u8> {
    let table = bootimg::rootfs::write::rootfs(entries, 4).unwrap();
    bootimg::write::image(&[
        ("init", b"init"),
        ("a", b"alpha bytes"),
        ("b", b"beta"),
        (ROOTFS, &table),
    ])
    .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use bootimg::rootfs::{DIRECTORY, REGULAR};

    fn entry(path: &str, mode: u32, file: u32) -> Entry<'_> {
        Entry {
            path,
            mode,
            uid: 7,
            gid: 8,
            file,
        }
    }

    #[test]
    fn the_tree_has_children_parents_inodes_links_and_bytes() {
        let bytes = test_image(&[
            entry("/bin", DIRECTORY | 0o755, 0),
            entry("/bin/ash", REGULAR | 0o755, 1),
            entry("/bin/ls", REGULAR | 0o755, 1),
            entry("/bin/sub", DIRECTORY | 0o700, 0),
            entry("/bin/sub/x", REGULAR | 0o644, 2),
            entry("/top", REGULAR | 0o644, 2),
        ]);
        let mut index = Index::new();
        let tree = load(&bytes, &mut index).unwrap();
        assert_eq!(tree.children(None), [0, 5]);
        assert_eq!(tree.children(Some(0)), [1, 2, 3]);
        assert_eq!(tree.children(Some(3)), [4]);
        assert_eq!(tree.children(Some(1)), [] as [u16; 0]);
        assert_eq!(tree.parent(0), None);
        assert_eq!(tree.parent(4), Some(3));
        assert_eq!(tree.find("/bin/sub/x"), Some(4));
        assert_eq!(tree.find("/bin/none"), None);
        // `ash` and `ls` are one file, `x` and `top` another.
        assert_eq!((tree.canonical(1), tree.canonical(2)), (1, 1));
        assert_eq!((tree.canonical(4), tree.canonical(5)), (4, 4));
        assert_eq!((tree.links(1), tree.links(2)), (2, 2));
        assert_eq!((tree.links(4), tree.links(5)), (2, 2));
        // `.`, the entry in the parent, and `..` of `sub`.
        assert_eq!((tree.links(0), tree.links(3)), (3, 2));
        assert_eq!(tree.root_links(), 1);
        assert_eq!(tree.data(1), b"alpha bytes");
        assert_eq!(tree.data(5), b"beta");
        assert_eq!(tree.data(0), b"");
    }

    #[test]
    fn symbolic_links_of_the_image_are_inodes_of_their_own_with_the_target_as_bytes() {
        use bootimg::rootfs::{SYMLINK, SYMLINK_MODE};
        let bytes = test_image(&[
            entry("/bin", DIRECTORY | 0o755, 0),
            entry("/bin/a", SYMLINK | SYMLINK_MODE, 2),
            entry("/bin/b", SYMLINK | SYMLINK_MODE, 2),
            entry("/bin/busybox", REGULAR | 0o755, 1),
        ]);
        let mut index = Index::new();
        let tree = load(&bytes, &mut index).unwrap();
        assert_eq!((tree.canonical(1), tree.canonical(2)), (1, 2));
        assert_eq!((tree.links(1), tree.links(2), tree.links(3)), (1, 1, 1));
        assert_eq!(tree.data(1), b"beta");
        let mut ram = crate::Ram::with_tree(proto_fs::Timestamp::ZERO, tree);
        // The listing of the directory shows the links.
        let mut fds = crate::Fds::default();
        let fd = ram.open(&mut fds, "/bin", proto_fs::READ_ONLY).unwrap();
        let mut names = alloc::vec::Vec::new();
        while let Some(record) = ram
            .directory_read(&mut fds, fd, proto_fs::Timestamp::ZERO)
            .unwrap()
        {
            names.push(record.name().to_vec());
        }
        assert_eq!(
            names,
            [
                b".".to_vec(),
                b"..".to_vec(),
                b"a".to_vec(),
                b"b".to_vec(),
                b"busybox".to_vec()
            ]
        );
        let a = ram.storage.resolve(b"/bin/a").unwrap();
        assert_eq!(ram.storage.node(a).unwrap().kind, crate::storage::SYMLINK);
        let mut out = [0; 16];
        assert_eq!(ram.storage.read(a, 0, &mut out), Ok(4));
        assert_eq!(&out[..4], b"beta");
    }

    #[test]
    fn the_files_of_an_image_have_the_time_of_its_build() {
        let entries = [
            entry("/f", REGULAR | 0o644, 1),
            entry("/d", DIRECTORY | 0o755, 0),
        ];
        let start = proto_fs::Timestamp::new(1_767_225_600, 5).unwrap();
        for (time, expected) in [(1_790_000_000, 1_790_000_000), (0, 1_767_225_600)] {
            let table = bootimg::rootfs::write::rootfs_at(&entries, 3, time).unwrap();
            let bytes = bootimg::write::image(&[
                ("init", b"init"),
                ("a", b"alpha bytes"),
                (ROOTFS, &table),
            ])
            .unwrap();
            let mut index = Index::new();
            let ram = crate::Ram::with_tree(start, load(&bytes, &mut index).unwrap());
            for path in [b"/f".as_slice(), b"/d"] {
                let node = ram.storage.resolve(path).unwrap();
                let times = ram.storage.node(node).unwrap().times;
                assert!(times.iter().all(|t| t.seconds == expected), "{path:?}");
            }
        }
    }

    #[test]
    fn a_symbolic_link_with_no_target_or_a_target_with_a_nul_is_refused() {
        use bootimg::rootfs::{SYMLINK, SYMLINK_MODE};
        let table =
            bootimg::rootfs::write::rootfs(&[entry("/l", SYMLINK | SYMLINK_MODE, 1)], 3).unwrap();
        for target in [&b""[..], b"a\0b"] {
            let bytes =
                bootimg::write::image(&[("init", b"init"), ("t", target), (ROOTFS, &table)])
                    .unwrap();
            let mut index = Index::new();
            assert!(matches!(load(&bytes, &mut index), Err(Error::BadLink(0))));
        }
    }

    #[test]
    fn account_boot_files_merge_into_the_one_fixed_etc_inode() {
        let entries = [
            Entry {
                path: "/etc",
                mode: DIRECTORY | 0o755,
                uid: 0,
                gid: 0,
                file: 0,
            },
            Entry {
                path: "/etc/conf",
                mode: DIRECTORY | 0o755,
                uid: 0,
                gid: 0,
                file: 0,
            },
            Entry {
                path: "/etc/group",
                mode: REGULAR | 0o644,
                uid: 0,
                gid: 0,
                file: 2,
            },
            Entry {
                path: "/etc/passwd",
                mode: REGULAR | 0o644,
                uid: 0,
                gid: 0,
                file: 1,
            },
        ];
        let passwd = b"root:x:0:0:root:/:/bin/ash\n";
        let group = b"root:x:0:root\n";
        let table = bootimg::rootfs::write::rootfs(&entries, 4).unwrap();
        let bytes = bootimg::write::image(&[
            ("init", b"init"),
            ("passwd", passwd),
            ("group", group),
            (ROOTFS, &table),
        ])
        .unwrap();
        let mut index = Index::new();
        let mut ram =
            crate::Ram::with_tree(proto_fs::Timestamp::ZERO, load(&bytes, &mut index).unwrap());
        let mut fds = crate::Fds::default();
        for (path, expected) in [
            ("/etc/passwd", passwd.as_slice()),
            ("/etc/group", group.as_slice()),
            ("/etc/motd", crate::MOTD),
        ] {
            let fd = ram.open(&mut fds, path, proto_fs::READ_ONLY).unwrap();
            let mut out = [0; 128];
            assert_eq!(
                ram.read_at(&mut fds, fd, &mut out, proto_fs::Timestamp::ZERO),
                Ok(expected.len())
            );
            assert_eq!(&out[..expected.len()], expected);
            ram.close(&mut fds, fd).unwrap();
        }
        let list = |ram: &mut crate::Ram<'_>, path| {
            let fd = ram.open(&mut fds, path, proto_fs::READ_ONLY).unwrap();
            let mut names = alloc::vec::Vec::new();
            while let Some(record) = ram
                .directory_read(&mut fds, fd, proto_fs::Timestamp::ZERO)
                .unwrap()
            {
                names.push(record.name().to_vec());
            }
            ram.close(&mut fds, fd).unwrap();
            names
        };
        let mut list = list;
        assert_eq!(
            list(&mut ram, "/"),
            [
                b".".to_vec(),
                b"..".to_vec(),
                b"etc".to_vec(),
                b"tmp".to_vec()
            ]
        );
        assert_eq!(
            list(&mut ram, "/etc"),
            [
                b".".to_vec(),
                b"..".to_vec(),
                b"motd".to_vec(),
                b"conf".to_vec(),
                b"group".to_vec(),
                b"passwd".to_vec()
            ]
        );
        assert_eq!(ram.information("/").unwrap().links, 4);
        assert_eq!(ram.information("/etc").unwrap().links, 3);
        assert_eq!(ram.information("/etc").unwrap().inode, 2);
        let info = ram.information("/etc/passwd").unwrap();
        assert_eq!((info.permissions, info.uid, info.gid), (0o644, 0, 0));
        assert_eq!(
            ram.open(&mut fds, "/etc/passwd", proto_fs::WRITE_ONLY),
            Err(proto_fs::ACCESS_DENIED)
        );
    }

    #[test]
    fn a_missing_or_bad_table_and_the_services_own_paths_are_refused() {
        let no_table = bootimg::write::image(&[("init", b"init")]).unwrap();
        assert!(matches!(
            load(&no_table, &mut Index::new()),
            Err(Error::Missing)
        ));
        assert!(matches!(
            load(b"nothing", &mut Index::new()),
            Err(Error::Image(_))
        ));
        let bad = bootimg::write::image(&[("init", b"init"), (ROOTFS, b"STAFROOT")]).unwrap();
        assert!(matches!(
            load(&bad, &mut Index::new()),
            Err(Error::Table(_))
        ));
        let bytes = test_image(&[entry("/tmp", DIRECTORY | 0o755, 0)]);
        assert!(matches!(
            load(&bytes, &mut Index::new()),
            Err(Error::Reserved(0))
        ));
        for path in ["/etc/motd", "/tmp/y"] {
            let parent = &path[..4];
            let bytes = test_image(&[
                entry(parent, DIRECTORY | 0o755, 0),
                entry(path, REGULAR | 0o644, 1),
            ]);
            assert!(load(&bytes, &mut Index::new()).is_err());
        }
        // Names that only start like them are the image's.
        let bytes = test_image(&[entry("/etcetera", REGULAR | 0o644, 1)]);
        assert!(load(&bytes, &mut Index::new()).is_ok());
    }
}
