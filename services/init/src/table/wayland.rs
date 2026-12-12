// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The pair probe of libwayland (xtask wl-pair): the server of tests/wl-pair is the one program
//! init starts, and it starts the client from the boot image's file `/bin/wl-pair-client` with
//! posix_spawn. The services are those of the probe of the descriptor calls (`POSIX_FDX_TABLE`),
//! whose record the server takes: the same budgets and the same CPUs, so the sum of the budgets
//! of each CPU is the sum of that table (the reserves `CPU0_RESERVE_PPM` and `CPU1_RESERVE_PPM`
//! stay as they are). The record of the server is a root with the quota of the probe of
//! processes: its child, the client, has the parent's quota.

use super::Record;
use super::ramfs::POSIX_FDX_TABLE;

/// The pair probe with the client's pools from `memfd_create`.
pub const WL_PAIR_TABLE: &[Record] = &[
    POSIX_FDX_TABLE[0],
    POSIX_FDX_TABLE[1],
    POSIX_FDX_TABLE[2],
    POSIX_FDX_TABLE[3],
    POSIX_FDX_TABLE[4],
    POSIX_FDX_TABLE[5],
    Record {
        name: "wl-pair-server",
        program: "wl-pair-server",
        args: b"wl-pair-server\0",
        ..POSIX_FDX_TABLE[6]
    },
    POSIX_FDX_TABLE[7],
    POSIX_FDX_TABLE[8],
];

/// The same with the client's pools from files of the runtime directory (`WL_PAIR_FILE`).
pub const WL_PAIR_FILE_TABLE: &[Record] = &[
    WL_PAIR_TABLE[0],
    WL_PAIR_TABLE[1],
    WL_PAIR_TABLE[2],
    WL_PAIR_TABLE[3],
    WL_PAIR_TABLE[4],
    WL_PAIR_TABLE[5],
    Record {
        args: b"wl-pair-server\0file\0",
        ..WL_PAIR_TABLE[6]
    },
    WL_PAIR_TABLE[7],
    WL_PAIR_TABLE[8],
];

/// The stress probe of the bounds of sockets with descriptions (xtask wl-pair stress): the hub is
/// the one program init starts, and it starts its clients from the boot image's file
/// `/bin/wl-bounds` with posix_spawn, so that they are of its root, which has the share of
/// descriptions in flight for them all. The services are those of the pair probe.
pub const WL_STRESS_TABLE: &[Record] = &[
    WL_PAIR_TABLE[0],
    WL_PAIR_TABLE[1],
    WL_PAIR_TABLE[2],
    WL_PAIR_TABLE[3],
    WL_PAIR_TABLE[4],
    WL_PAIR_TABLE[5],
    Record {
        name: "wl-bounds",
        program: "wl-bounds",
        args: b"wl-bounds\0hub\0",
        ..WL_PAIR_TABLE[6]
    },
    WL_PAIR_TABLE[7],
    WL_PAIR_TABLE[8],
];
