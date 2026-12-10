// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The handles the layer service holds at most, counted by what holds them (the comment of its
//! record in `services/init/src/table/pkg.rs` says the same in words), and the number its record
//! allows. A host test of xtask (`the_handles_of_the_layer_service_are_counted`) fails when the
//! count grows past the limit or the number changes without this table: a thread or a session that
//! needs handles says so here first (#663).

/// What holds handles, and how many at most.
pub const HELD: [(&str, usize); 7] = [
    // One copy of an identity session for each bound session of a program (`SESSIONS`).
    ("copies of identity sessions", 192),
    // A pass or a Vouch copy in flight.
    ("a pass or a copy of Vouch in flight", 1),
    // The channels, the notifications of the steps, the sessions with the two file services and
    // the notary, the page of the generations, the console, the timers of the heartbeat and of the
    // registrar.
    ("its own", 24),
    // The worker thread: two sessions, the window, the channel with the kick, the notification
    // and the thread; the hasher: its session, the window, the channel, the kick, the
    // notification and the thread.
    ("the worker thread and the hasher", 8 + 6),
    // The data thread: its session, its notification of the loop, its channel and kick, the thread.
    ("the data thread", 5),
    // The channels of programs that wait for a copy (WAIT with a handle).
    (
        "channels of programs that wait for a copy or an event of the service (READY)",
        16,
    ),
    // The limit of 256 less this count is what is left for the unforeseen.
    ("(a rounding the record has carried since the hasher)", 1),
];

/// The handles in all.
pub const TOTAL: usize = {
    let mut sum = 0;
    let mut i = 0;
    while i < HELD.len() {
        sum += HELD[i].1;
        i += 1;
    }
    sum
};
