// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The names and units of the metrics. The `system.*` names follow the OpenTelemetry semantic
//! conventions for system metrics (all in Development). `cwrelay.*` is the reporter about itself
//! and keeps its form; every other name of ours is `stafeto.*`, and no new name carries a unit.
//! A change of a name is a request of its own with a line in the release notes.

/// A metric: its name and its unit.
pub type Name = (&'static str, &'static str);

pub const CPU_TIME: Name = ("system.cpu.time", "s");
pub const MEMORY_USAGE: Name = ("system.memory.usage", "By");
pub const PROCESS_COUNT: Name = ("system.process.count", "{process}");
pub const THREAD_COUNT: Name = ("stafeto.thread.count", "{thread}");
pub const UPTIME: Name = ("system.uptime", "s");
pub const NETWORK_IO: Name = ("system.network.io", "By");
pub const NETWORK_PACKETS: Name = ("system.network.packet.count", "{packet}");
pub const NETWORK_DROPPED: Name = ("system.network.packet.dropped", "{packet}");
pub const CONNECTION_COUNT: Name = ("system.network.connection.count", "{connection}");
pub const FLOW_COUNT: Name = ("stafeto.network.flow.count", "{flow}");
pub const SERVICE_RESTARTS: Name = ("stafeto.service.restarts", "{restart}");
pub const SERVICE_OVERRUNS: Name = ("stafeto.service.budget.overruns", "{overrun}");
pub const DISK_IO: Name = ("system.disk.io", "By");
pub const DISK_OPERATIONS: Name = ("system.disk.operations", "{operation}");
pub const FILESYSTEM_USAGE: Name = ("system.filesystem.usage", "By");
/// The name of the data volume's disk.
pub const DATA_DISK: &str = "datadisk";
/// The values of `system.filesystem.state`, in the order of `Volume::space`.
pub const FILESYSTEM_STATES: [&str; 3] = ["used", "free", "reserved"];
/// The values of `network.connection.state`, in the order of `Connections::states`.
pub const CONNECTION_STATES: [&str; 5] = [
    "listen",
    "established",
    "syn_received",
    "close_wait",
    "time_wait",
];

/// The figures of the reporter about itself, in the order of `Own`: name, unit and whether it is
/// a cumulative counter (a gauge otherwise).
pub const OWN: [(&str, &str, bool); 15] = [
    ("cwrelay.sent", "{request}", true),
    ("cwrelay.refused", "{request}", true),
    ("cwrelay.retries", "{retry}", true),
    ("cwrelay.dropped", "{line}", true),
    ("cwrelay.partial", "{request}", true),
    ("cwrelay.refreshes", "{refresh}", true),
    ("cwrelay.circuits", "{opening}", true),
    ("cwrelay.log_lines_queued", "{line}", false),
    ("cwrelay.rss_kb", "KiBy", false),
    ("cwrelay.cpu_ms", "ms", true),
    ("cwrelay.console_lost", "{line}", true),
    ("cwrelay.console_malformed", "{line}", true),
    ("cwrelay.console_refused", "{line}", true),
    ("cwrelay.console_terminal_bytes", "By", true),
    ("cwrelay.source_errors", "{error}", true),
];

/// The name of the one interface.
pub const INTERFACE: &str = "eth0";
