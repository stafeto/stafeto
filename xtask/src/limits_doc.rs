// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The numbers of the Limits sections of `docs/layers.md` and `docs/data.md` against the constants
//! of the crates. A number of a table that differs from its constant, a row nobody checks and a row
//! the table lacks each fail the test, so a change of a limit in the code stops until the document
//! says the same. The constants a crate keeps public are read as values; the few that live in a
//! private place (the table of a service's binary, a constant of the file service of another
//! crate) are read from their line of the source.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    /// A table row of a document: the label, the value as written and the text of the last cell.
    type Rows = BTreeMap<String, (String, String)>;

    fn text_of(path: &str) -> String {
        let file = crate::root().join(path);
        std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()))
    }

    /// The rows of the tables of the section that starts with the line `heading`, up to the next
    /// heading of the same or a higher level: label to (value, last cell).
    fn rows_of(doc: &str, heading: &str) -> Rows {
        let level = heading.chars().take_while(|c| *c == '#').count();
        let text = text_of(doc);
        let mut lines = text.lines().skip_while(|l| *l != heading);
        assert!(lines.next().is_some(), "{doc} has no line {heading:?}");
        let mut rows = Rows::new();
        for line in lines {
            let hashes = line.chars().take_while(|c| *c == '#').count();
            if hashes > 0 && hashes <= level && line[hashes..].starts_with(' ') {
                break;
            }
            let cells: Vec<&str> = line
                .trim()
                .trim_matches('|')
                .split('|')
                .map(str::trim)
                .collect();
            if !line.trim_start().starts_with('|')
                || cells.len() != 3
                || cells[0] == "Limit"
                || cells[0].starts_with("---")
            {
                continue;
            }
            let label = cells[0].to_owned();
            assert!(
                rows.insert(label.clone(), (cells[1].to_owned(), cells[2].to_owned()))
                    .is_none(),
                "{doc}: the row {label:?} is twice"
            );
        }
        rows
    }

    /// The number of a cell: digits with commas ("10,240").
    fn number(cell: &str) -> u64 {
        cell.replace(',', "")
            .parse()
            .unwrap_or_else(|_| panic!("{cell:?} is no number"))
    }

    /// The value of `const NAME: type = expression;` in the file `path`: the expression is numbers
    /// (with `_`) joined by `*`.
    fn source_const(path: &str, name: &str) -> u64 {
        let text = text_of(path);
        let line = text
            .lines()
            .find(|l| {
                let l = l.trim_start();
                let l = l
                    .strip_prefix("pub(crate) ")
                    .or_else(|| l.strip_prefix("pub "))
                    .unwrap_or(l);
                l.starts_with(&format!("const {name}: "))
            })
            .unwrap_or_else(|| panic!("{path} has no const {name}"));
        let expression = line
            .split_once('=')
            .and_then(|(_, rest)| rest.split_once(';'))
            .map(|(e, _)| e)
            .unwrap_or_else(|| panic!("{path}: const {name} has no value on its line"));
        expression
            .split('*')
            .map(|factor| {
                factor
                    .trim()
                    .replace('_', "")
                    .parse::<u64>()
                    .unwrap_or_else(|_| panic!("{path}: const {name}: {factor:?} is no number"))
            })
            .product()
    }

    /// `const NAME: usize = N + proto_wire::clones::ROOT_PLACES;` as a number.
    fn source_const_sum(path: &str, name: &str) -> u64 {
        let text = text_of(path);
        let line = text
            .lines()
            .find(|l| l.trim_start().starts_with(&format!("pub const {name}: ")))
            .unwrap_or_else(|| panic!("{path} has no const {name}"));
        let expression = line
            .split_once('=')
            .and_then(|(_, r)| r.split_once(';'))
            .map(|(e, _)| e)
            .unwrap();
        expression
            .split('+')
            .map(|term| match term.trim() {
                "proto_wire::clones::ROOT_PLACES" => proto_wire::clones::ROOT_PLACES as u64,
                n => n
                    .parse()
                    .unwrap_or_else(|_| panic!("{path}: {name}: {n:?}")),
            })
            .sum()
    }

    /// Checks the rows of one section against `expected` (label, value): every expected label is a
    /// row with that value, and the section has no other row.
    fn check(doc: &str, heading: &str, expected: &[(&str, u64)]) {
        let rows = rows_of(doc, heading);
        let mut wrong = Vec::new();
        for (label, value) in expected {
            match rows.get(*label) {
                None => wrong.push(format!("{doc} {heading}: no row {label:?}")),
                Some((cell, _)) if number(cell) != *value => wrong.push(format!(
                    "{doc} {heading}: {label:?} says {cell}, the code has {value}"
                )),
                Some(_) => {}
            }
        }
        for label in rows.keys() {
            if !expected.iter().any(|(l, _)| l == label) {
                wrong.push(format!(
                    "{doc} {heading}: the row {label:?} has no constant"
                ));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// The length of `/.layers/NN`, which the volume path of every name of the live layer starts with.
    const LAYER_ROOT: usize = "/.layers/00".len();
    /// The bytes of `.wh..wh.lnk.`, which the file of a symbolic link has in front of the name.
    const LINK_PREFIX: usize = ".wh..wh.lnk.".len();

    #[test]
    fn layers_limits_on_a_volume_are_the_constants() {
        use layerd::{composition, index, squash};
        let mark_arena = source_const("services/layerd/src/squash.rs", "MARK_ARENA");
        check(
            "docs/layers.md",
            "### On a volume",
            &[
                (
                    "Layers on a volume, the live layer among them",
                    composition::MAX_LAYERS as u64,
                ),
                (
                    "Snapshots (FREEZE) a new volume takes before a layer must go",
                    snapshots_of_a_new_volume(),
                ),
                ("Lines of COMPOSITION", composition::MAX_LINES as u64),
                ("Highest layer number", u64::from(proto_layer::NUMBER_MAX)),
                (
                    "Entries (names and marks of deletion) in the index of all layers",
                    index::ENTRIES_MAX as u64,
                ),
                ("Bytes of names in the index", index::ARENA as u64),
                (
                    "Removed entries that open listings still hold",
                    index::PENDING_MAX as u64,
                ),
                (
                    "Marks and opaque markers a SQUASH accepts",
                    squash::MARKS_MAX as u64,
                ),
                ("Bytes of the paths of those marks", mark_arena),
                ("Directories on the volume", proto_data::DIRS_MAX),
                ("Metadata pairs on the volume", proto_data::PAIRS_MAX),
                ("Entries in a directory", proto_data::DIR_ENTRIES_MAX as u64),
            ],
        );
    }

    /// The FREEZE calls the first composition of a volume takes (one live layer), which the
    /// composition counts itself.
    fn snapshots_of_a_new_volume() -> u64 {
        use layerd::composition::{Composition, Note};
        let mut c = Composition::first();
        let mut taken = 0;
        while let Some(next) = c.frozen(0, Note::NONE) {
            c = next;
            taken += 1;
        }
        taken
    }

    #[test]
    fn layers_limits_of_the_services_are_the_constants() {
        let netd = "services/netd/src/net.rs";
        check(
            "docs/layers.md",
            "### In the services",
            &[
                (
                    "Places of the table of sessions of the RAM file service one user other than 0 holds, by its real user ID, the sessions and the images of its programs together",
                    source_const("services/ramfs/src/places.rs", "USER_MOST"),
                ),
                (
                    "Places of that table that users other than 0 leave free for user 0",
                    source_const("services/ramfs/src/places.rs", "RESERVE"),
                ),
                (
                    "Clones of the pipe service, and of the terminal service, one user other than 0 holds, by its real user ID",
                    proto_wire::clones::USER_MOST as u64,
                ),
                (
                    "Places of the table of clones of each of those services that users other than 0 leave free for user 0",
                    proto_wire::clones::RESERVE as u64,
                ),
                (
                    "Clones of each of those services that the requests with no vouched identity take, all of them together",
                    proto_wire::clones::UNNAMED_MOST as u64,
                ),
                (
                    "Clones of each of those services that replace dead or forged sessions in VERIFY_SESSION, all of them together",
                    proto_wire::clones::REPLACEMENT_MOST as u64,
                ),
                (
                    "Processes one real user ID other than 0 has at once, zombies and processes being loaded among them",
                    source_const("services/process/src/records.rs", "USER_PROCESSES"),
                ),
                (
                    "Records of the process service that users other than 0 leave free for user 0",
                    source_const("services/process/src/records.rs", "RECORD_RESERVE"),
                ),
                (
                    "Places of the loaders, of 16, that users other than 0 leave free for user 0",
                    source_const("services/process/src/loaders.rs", "LOADER_RESERVE"),
                ),
                (
                    "Places of the loaders one real user ID other than 0 holds at once, committed loads that wait for their take among them",
                    source_const("services/process/src/loaders.rs", "LOADERS_OF_USER"),
                ),
                (
                    "Quotas of the caller's record that a start by a user other than 0 leaves in the pool of the process service",
                    source_const("services/process/src/loaders.rs", "USER_RESERVE_QUOTAS"),
                ),
                (
                    "Sessions of the data file service",
                    datafs::server::SESSIONS as u64,
                ),
                (
                    "Sessions of one user other than 0 in the data file service",
                    datafs::admit::USER_MOST as u64,
                ),
                (
                    "Sessions of the data file service cloned before a BIND, for user 0 or for nobody",
                    datafs::admit::UNNAMED_MOST as u64,
                ),
                (
                    "Sessions of one user other than 0 in the layer service",
                    source_const("services/layerd/src/sessions.rs", "USER_MOST"),
                ),
                (
                    "Sessions cloned before a BIND, for user 0 or for nobody",
                    source_const("services/layerd/src/sessions.rs", "UNNAMED_MOST"),
                ),
                (
                    "Descriptions open in the data file service",
                    datafs::server::DESCRIPTIONS as u64,
                ),
                (
                    "Descriptions of one user other than 0 in the data file service",
                    datafs::admit::USER_DESCRIPTIONS as u64,
                ),
                (
                    "Descriptions one session of the data file service holds",
                    datafs::server::HELD_MAX as u64,
                ),
                ("Files of the volume open at once", datafs::FILES as u64),
                (
                    "Files of the volume that one user other than 0 holds open",
                    datafs::admit::USER_FILES as u64,
                ),
                (
                    "Directories of the volume open at once",
                    datafs::DIRS as u64,
                ),
                (
                    "Directories of the volume that one user other than 0 holds open for reading",
                    datafs::admit::USER_DIRS as u64,
                ),
                (
                    "Clones of one client of init in the data file service",
                    datafs::server::ROOT_CLONES as u64,
                ),
                (
                    "Sessions of the layer service",
                    layerd::sessions::SESSIONS as u64,
                ),
                (
                    "Sessions one process holds in the layer service",
                    layerd::sessions::PER_PROCESS as u64,
                ),
                (
                    "Places of a table of sessions kept for the root of a service",
                    proto_wire::clones::ROOT_PLACES as u64,
                ),
                (
                    "Sessions of the network service",
                    source_const_sum(netd, "SESSIONS"),
                ),
                (
                    "Directory descriptions in the layer service",
                    layerd::descriptions::PLACES as u64,
                ),
                (
                    "Directory descriptions one session of the layer service holds",
                    layerd::descriptions::PER_SESSION as u64,
                ),
                (
                    "Directory descriptions the sessions of one process hold",
                    layerd::descriptions::PER_PROCESS as u64,
                ),
                (
                    "Jobs the layer service holds at once",
                    layerd::jobs::JOBS as u64,
                ),
                (
                    "Copies up the layer service holds at once",
                    layerd::copy::PLACES as u64,
                ),
                ("Jobs one session holds", layerd::jobs::PER_SESSION as u64),
                (
                    "Seconds the build of the index may go on with no step that made progress",
                    layerd::buildwatch::STALL_NS / 1_000_000_000,
                ),
                (
                    "Programs that wait for the end of the build of the index",
                    layerd::copy::WAITERS as u64,
                ),
                (
                    "Sockets of the network service",
                    netd::places::SOCKETS_MAX as u64,
                ),
                ("Descriptors of one process", posix_fd::OPEN_MAX as u64),
                (
                    "Clones of one root in the network service",
                    source_const(netd, "ROOT_CLONES"),
                ),
                (
                    "Backlog of `listen`",
                    source_const("services/netd/src/queue.rs", "BACKLOG_MAX"),
                ),
            ],
        );
        // The descriptors of a process and of a session of the network service are one number.
        assert_eq!(source_const(netd, "OPEN_MAX"), posix_fd::OPEN_MAX as u64);
    }

    #[test]
    fn layers_sizes_are_the_constants() {
        check(
            "docs/layers.md",
            "### Sizes",
            &[
                ("Size of a file", proto_data::FILE_MAX),
                (
                    "Path of a name in the live layer",
                    (proto_data::MAX_PATH - LAYER_ROOT) as u64,
                ),
                (
                    "Path of a symbolic link in the live layer",
                    (proto_data::MAX_PATH - LAYER_ROOT - LINK_PREFIX) as u64,
                ),
                ("Path of the RAM file service", proto_fs::MAX_PATH as u64),
                ("Path below `/data`", proto_data::MAX_PATH as u64),
                ("Name", proto_data::NAME_MAX as u64),
                (
                    "LINK_MAX of the layered root and of `/data`",
                    link_max_of_the_volume(),
                ),
                (
                    "LINK_MAX of the RAM file service",
                    source_const("services/ramfs/src/storage.rs", "DENTRY_SHARE"),
                ),
                (
                    "Pages of a process's quota that the layer client takes",
                    proto_fs::names::CLIENT_PAGES,
                ),
            ],
        );
        // The probe of the layered root, which runs in ci, says the same number.
        assert!(
            text_of("tests/layer-posix/layer.c")
                .contains("pathconf(\"/etc/layer-lower\", _PC_LINK_MAX) == 1"),
            "the probe of the layered root no longer checks LINK_MAX of 1"
        );
        assert!(
            text_of("tests/layer-posix/layer.c")
                .contains("pathconf(\"/tmp\", _PC_LINK_MAX) == 384")
        );
    }

    /// The `pathconf` answer for a file of the layered root and of `/data`: a volume with no hard
    /// links (the layer service answers TOO_MANY_LINKS to `link`).
    fn link_max_of_the_volume() -> u64 {
        1
    }

    #[test]
    fn layers_command_limits_are_the_constants() {
        assert_eq!(layer::STARTING_WINDOW_MS % 1000, 0);
        assert_eq!(layer::BUSY_PAUSE_MS % 1000, 0);
        check(
            "docs/layers.md",
            "### Limits of the command",
            &[
                (
                    "Seconds the command waits for a service that builds its index",
                    layer::STARTING_WINDOW_MS / 1000,
                ),
                (
                    "Sends of a request that is answered BUSY",
                    u64::from(layer::BUSY_TRIES),
                ),
                (
                    "Seconds between two sends of a BUSY request",
                    layer::BUSY_PAUSE_MS / 1000,
                ),
                (
                    "Orders that wait in the queue of the service",
                    layerd::queue::QUEUE_MAX as u64,
                ),
                ("Bytes of the note of `freeze -m`", layer::NOTE_MAX as u64),
                (
                    "Digits of a chain id the command accepts at least",
                    layer::PREFIX_MIN as u64,
                ),
            ],
        );
        // The note of a snapshot and the note of a layer are one limit.
        assert_eq!(layer::NOTE_MAX, proto_layer::NOTE_MAX);
    }

    #[test]
    fn layers_statuses_are_the_codes() {
        let text = text_of("docs/layers.md");
        for (name, code) in [
            ("TOO_MANY", proto_layer::TOO_MANY),
            ("BUSY", proto_layer::BUSY),
            ("WRITERS", proto_layer::WRITERS),
        ] {
            assert!(
                text.contains(&format!("{name} ({code})")),
                "docs/layers.md does not say {name} ({code})"
            );
        }
        // The layers a SQUASH may join and the layers of the volume are one number.
        assert_eq!(layerd::squash::SOURCES_MAX, layerd::composition::MAX_LAYERS);
    }

    #[test]
    fn data_limits_are_the_constants() {
        check(
            "docs/data.md",
            "## Limits",
            &[
                (
                    "Directories on a volume (the root and the hidden directory for unlinked open files count)",
                    proto_data::DIRS_MAX,
                ),
                ("Metadata pairs on a volume", proto_data::PAIRS_MAX),
                ("Entries in a directory", proto_data::DIR_ENTRIES_MAX as u64),
                ("Size of a file", proto_data::FILE_MAX),
                ("Path", proto_data::MAX_PATH as u64),
                ("Name", proto_data::NAME_MAX as u64),
                (
                    "Descriptions a session holds",
                    datafs::server::HELD_MAX as u64,
                ),
                (
                    "Descriptions open in the service (all sessions)",
                    datafs::server::DESCRIPTIONS as u64,
                ),
                (
                    "Descriptions of one real user ID other than 0",
                    datafs::admit::USER_DESCRIPTIONS as u64,
                ),
                (
                    "Files of the volume open at once (shared by the descriptions of one path)",
                    datafs::FILES as u64,
                ),
                (
                    "Files of the volume that one real user ID other than 0 holds open",
                    datafs::admit::USER_FILES as u64,
                ),
                (
                    "Directories of the volume open at once",
                    datafs::DIRS as u64,
                ),
                (
                    "Directories of the volume that one real user ID other than 0 holds open for reading",
                    datafs::admit::USER_DIRS as u64,
                ),
                (
                    "Clones of a process tree (`fork`, `posix_spawn`)",
                    datafs::server::ROOT_CLONES as u64,
                ),
                ("LINK_MAX (`pathconf`)", link_max_of_the_volume()),
            ],
        );
    }

    /// The numbers of the start area and of the data protocol that `docs/packages.md` states.
    #[test]
    fn packages_numbers_are_the_constants() {
        let start = source_const("proto/loader/src/lib.rs", "START_VERSION");
        let slots = source_const("proto/loader/src/lib.rs", "SLOTS");
        let data = source_const("proto/data/src/lib.rs", "VERSION");
        let text = text_of("docs/packages.md");
        for needle in [
            format!("of the {slots} slots of the start area, `START_VERSION` {start})"),
            format!("`proto_data::VERSION` ({data})"),
        ] {
            assert!(text.contains(&needle), "docs/packages.md lacks `{needle}`");
        }
    }

    /// The release notes link the section.
    #[test]
    fn the_release_notes_link_the_limits() {
        let notes = text_of("docs/releases/0.7.0.md");
        assert!(
            notes.contains("docs/layers.md"),
            "docs/releases/0.7.0.md does not name docs/layers.md"
        );
        assert!(text_of("docs/data.md").contains("docs/layers.md"));
    }
}
