// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The table of init (spec 13.4): what it starts, and the checks the
//! table passes before init starts anything. A record is a service, which
//! registers its channel, sends heartbeats and serves the records that
//! connect to it, or a client, which does none of that (the shell, the
//! test program `checker`). `check` refuses a table init could not keep
//! its promises with, and gives the order to start the records in:
//! services before their clients, among those ready the highest ceiling
//! first, then the order of the table. `TABLE` is the table init starts:
//! the one that ships, or a table of the test images, which a feature of
//! the build names (`table-test`, `table-cycle`, `table-ceiling`).

use crate::PAGE;
use crate::holders::{PIN_HOLDER_NAMES, PIN_HOLDERS_MAX};
use crate::watch::Watch;
use core::fmt;
use core::ops::RangeInclusive;
use proto_init::{OWN_ARGS_MAX, START_NAMES};
use proto_wire::Name;

/// The records of a table at most: the checks, LIST and the queue of the
/// worker stay short.
pub const MAX_RECORDS: usize =
    17 + cfg!(feature = "aws-otel") as usize + cfg!(any(test, feature = "table-aws-qemu")) as usize;
/// The highest ceiling of a record: init's worker thread works one level
/// above the ceiling of the service it works for, at most at 62, under
/// init's 63 (spec 8).
pub const MAX_CEILING: u8 = 61;
/// The most handles a process has room for (process_create, spec 5.1).
pub const HANDLE_LIMIT_MAX: u32 = 16_384;
/// The least quota of a record: a program that owns no object loads and
/// runs with 15 pages (spec 7.5).
pub const MIN_QUOTA: u64 = 15 * PAGE;
/// The DMA objects of a record at most: the network service with two
/// devices has seven (table/net.rs).
pub const MAX_DMA: usize = 8;
/// The names of the start data of an instance at most, besides `process`
/// and `thread`: those of rt::startup (NAMES_MAX), which the worker's giver
/// holds (worker.rs). Ten since the network service on EC2 gets `llq` and `msi` besides the
/// eight it had with the time stamps of a measurement (kernel decision llq, 2026-12-18), and
/// twelve since the windows of an MSI-X table and its pending array outside BAR 0 (`msix`,
/// `msixpba`).
pub const START_DATA_MAX: usize = 12;
/// The name of the copy of the MSI device of the record's function, with MANAGE and
/// TRANSFER, which init gives in the start data of a record with a write-combined window:
/// the service pins the memory of its clients to the device (`dma_pin`) under it.
pub const MSI: &str = "msi";

/// The window over the pages of a function's MSI-X table, where no other window of the record
/// holds them (`At::MsixTable`).
pub const MSIX_WINDOW: &str = "msix";
/// The same for its pending bit array (`At::MsixPba`).
pub const MSIX_PBA_WINDOW: &str = "msixpba";

/// Whether init makes this window for the start data, so that it takes no room in the reply to
/// REGISTER: a write-combined window, or one the walk of the functions places over an MSI-X
/// table or its pending bit array. The kind of the window decides, and its name is the
/// service's own: a record's `At::Fixed` window called `msix` goes in the reply.
pub fn is_start_window(w: &Window) -> bool {
    w.write_combine
        || matches!(
            w.at,
            At::MsixTable { .. } | At::MsixPba { .. } | At::MsixFound
        )
}

/// Whether the window goes to the instance in the reply to REGISTER.
pub fn is_in_reply(w: &Window) -> bool {
    !is_start_window(w) && w.at != At::Kept
}

/// Whether init gives `r` its MSI device in the start data: a record that holds a
/// write-combined window.
pub fn gives_msi(r: &Record) -> bool {
    r.windows
        .iter()
        .any(|w| w.write_combine && w.at != At::Framebuffer)
}

/// The names init gives in start data besides the DMA objects (worker.rs):
/// no window, binding or DMA object takes one.
pub const START_DATA_NAMES: [&str; 14] = [
    proto_init::VPN_CONFIG,
    MSI,
    "console",
    "log",
    "trace",
    PROCESS_SERVICE,
    BOOT_IMAGE,
    IDENTITY_SESSION,
    SEED,
    proto_init::relay::CHANNEL,
    PIN_HOLDER_NAMES[0],
    PIN_HOLDER_NAMES[1],
    PIN_HOLDER_NAMES[2],
    PIN_HOLDER_NAMES[3],
];
/// The name of the page of the boot seed (abi::INIT_SEED) in the start
/// data of the entropy service: a copy with MAP_READ, MAP_WRITE and
/// TRANSFER, for every instance. The page stays with init, which never
/// maps it; the service takes the seed from it and keeps a key for the
/// next instance there (services/entropy).
pub const SEED: &str = "seed";
/// The name of the boot image, read-only, in the start data of the
/// process service, which loads the POSIX processes from there (serve.rs),
/// of the RAM file service, which shows the files of its table, and of the
/// clock service, which reads the start time of a VZ machine from it.
pub const BOOT_IMAGE: &str = "bootimage";
/// The name of the RAM file service's record: it gets the boot image.
pub const RAM_SERVICE: &str = "ramfs";
/// What init puts before the own arguments of the RAM file service when the table has the data
/// service: the name below the root that the volume owns (`proto_fs::RAM_MOUNT_ARG` and a space).
/// With no data service the service redirects nothing.
const RAM_MOUNT_FIRST: &[u8] = b"mount=data ";
/// The same for a table that has the layer service too: the root is layered, and the RAM file
/// service refuses the writes of a POSIX session outside the pass-through names
/// (`proto_fs::RAM_LAYERED_ARG`).
const RAM_LAYERED_FIRST: &[u8] = b"mount=data layered ";

/// The arguments that go before those of the record `name` of `table`: the mount of the data
/// volume for the RAM file service of a table that has the data service (and the word `layered`
/// when it has the layer service), nothing for any other.
pub fn first_args(table: &[Record], name: &str) -> &'static [u8] {
    if name == RAM_SERVICE && table.iter().any(|record| record.name == DATA_SERVICE) {
        if table.iter().any(|record| record.name == LAYER_SERVICE) {
            RAM_LAYERED_FIRST
        } else {
            RAM_MOUNT_FIRST
        }
    } else {
        &[]
    }
}
/// The roots the services of `table` register with the process service (`ROOT_SERVICES`), as a
/// mask by root number: init gives it to the process service in the line `roots=` of its own
/// arguments, and TakeRoot for a root outside it answers ABSENT at once.
pub fn roots_mask(table: &[Record]) -> u32 {
    let mut mask = 0;
    for (service, mark) in ROOT_SERVICES {
        if table.iter().any(|record| record.name == *service)
            && let Some(root) = proto_process::root_of(proto_process::NOTARY | mark)
        {
            mask |= 1 << root;
        }
    }
    mask
}

pub const CLOCK_SERVICE: &str = "clock";
pub const PIPE_SERVICE: &str = "pipe";
/// The network service's name.
pub const NET_SERVICE: &str = "net";
/// The entropy service's name.
pub const ENTROPY_SERVICE: &str = "entropy";
/// The clients init gives the RAM file service's boot profile
/// (proto_fs::BOOT_PROFILE): the diagnostic client of the RAM service and
/// the network service, which reads `/etc/netd.conf` as the boot root, and the power service of the
/// Raspberry Pi 5, which reads `/etc/wdog-limit` and looks for `/run/reboot`, and its pin service, which
/// reads `/etc/gpio.conf`.
pub const BOOT_PROFILE_CLIENTS: &[&str] = &[
    POWER_SERVICE,
    "ramfs-probe",
    NET_SERVICE,
    "layer-probe",
    "datakey",
    "datakey-probe",
    LAYER_SERVICE,
    PIN_SERVICE,
];

/// The data file service's name (services/datafs).
pub const DATA_SERVICE: &str = "datafs";
/// The layer service's name (services/layerd): the names of the layered root over the live layer on
/// the data volume. It is a native client of the data file service and of the RAM file service (the
/// boot profile), asks the process service who a client is, and registers its root with it.
pub const LAYER_SERVICE: &str = "layerd";
/// The bytes that only an init built with the feature `layered-root` carries: `cargo xtask aws image`
/// and the release check look for them in the file `init` of the image of the shell on EC2.
#[cfg(feature = "layered-root")]
#[used]
pub static LAYERED_ROOT_MARK: [u8; 20] = *b"stafeto-layered-root";
/// The native clients of the data file service: init gives their sessions with it the label
/// `proto_data::SERVICE`, which the service reads as the identity of user 0, group 0 with no
/// supplementary groups and no file size limit. Every record of any table that connects to
/// `datafs` and is not a POSIX process is here (a test walks the tables); a POSIX process gets
/// its session with the service from the process service and binds it with a copy of its identity
/// session, and never gets the label. `cwrelay` connects for STATS alone and gets no label either.
pub const DATA_SERVICE_CLIENTS: &[&str] = &["datakey", "data-probe", "stop-writer", LAYER_SERVICE];

pub fn vpn_mark(client: &Record, service: &[u8], generation: u32) -> Option<u64> {
    (client.name == "wgd"
        && client.program == "wgd"
        && !client.is_posix()
        && service == NET_SERVICE.as_bytes())
    .then(|| proto_init::vpn_mark(generation))
}

/// The label mark of the session that `client` gets by asking for `service`: the data file
/// service's `SERVICE` for a native client of `DATA_SERVICE_CLIENTS`, none for any other client
/// and for every POSIX process.
pub fn data_mark(client: &Record, service: &[u8]) -> Option<u64> {
    (service == DATA_SERVICE.as_bytes()
        && DATA_SERVICE_CLIENTS.contains(&client.name)
        && !client.is_posix())
    .then_some(proto_data::SERVICE)
}

/// The client init gives the RAM file service's layer session
/// (`proto_fs::LAYERS`, attach and detach of package files): the diagnostic client of the
/// layers now, the package service later. It asks for the session by the name
/// `RAM_LAYERS`, which is the RAM service under another mark; its record connects to
/// `ramfs` as for any session.
pub const LAYER_CLIENTS: &[&str] = &["layer-probe", "pkgd"];
/// The name a layer client connects by to get the layer session of the RAM service.
pub const RAM_LAYERS: &str = "ramfs/layers";

/// Whether `client` asking for `name` gets the layer session of the RAM service: only the
/// client the table names, by the name `RAM_LAYERS`.
pub fn layer_grant(client: &Record, name: &[u8]) -> bool {
    name == RAM_LAYERS.as_bytes() && LAYER_CLIENTS.contains(&client.name) && !client.is_posix()
}

/// The label marks of the composition service's privileged sessions
/// (proto_comp: MANAGER_MARK, INPUT_MARK and SCENE_MARK): the clients the table
/// names get a session of the compositor (the service `gpu`) with the mark, and
/// nothing else gives one.
pub const COMP_MANAGER_MARK: u64 = 1 << 60;
pub const COMP_INPUT_MARK: u64 = 1 << 59;
pub const COMP_SCENE_MARK: u64 = 1 << 54;
/// The window manager of the images that have one, and the probe that stands
/// in for it. `desk` is the manager of the desk image (`table::desk`).
pub const COMP_MANAGERS: &[&str] = &["wm", "focus-wm", "top-wm", "desk"];
/// The managers that may be processes of POSIX, by the name of their record:
/// `desk` alone. Like a scene's holder, a POSIX manager has its session made
/// here, by init, as a CONNECT of the record's program asks it, so the mark
/// needs nothing of the process service. The sessions the manager gives its
/// children (`posix_spawn`) are clones, which carry no mark (the compositor's
/// CLONE), and `exec` moves the session with its mark to the new image, so the
/// window layer refuses `exec` (EPERM) in a process that subscribed as the manager.
pub const COMP_POSIX_MANAGERS: &[&str] = &["desk"];
/// The programs that inject events as a device would: the probes only.
pub const COMP_INJECTORS: &[&str] = &["focus-inject", "wm-inject", "lvgl-inject", "frame-load"];

/// The holders of a scene: the programs that put the windows of others on the
/// screen (the probe of the scene, and the demo and probe of the library of
/// OpenWF Composition). A record of POSIX may be one: its session with the
/// compositor is made here, by init, as a CONNECT of the record's program asks
/// it, so the mark needs nothing of the process service. The sessions a process
/// of POSIX gives its children are clones, which carry no mark (the
/// compositor's CLONE), and `exec` moves the session as it is.
pub const COMP_SCENES: &[&str] = &["comp-probe-s", "wfc-demo"];

/// The mark of the terminal service's session that `client` gets by asking for `service`: the
/// screen's service, a program of init's with no identity of the process service, may open the
/// screen's terminal with it (`proto_tty::SCREEN`).
pub fn screen_mark(client: &Record, service: &[u8]) -> Option<u64> {
    (client.name == "screen"
        && client.program == "screen"
        && !client.is_posix()
        && service == b"tty")
        .then_some(proto_tty::SCREEN)
}

/// The mark of the compositor's session that `client` gets by asking for
/// `service`: the scene's, the manager's, the input's, or none. A record of
/// POSIX has the scene's mark by `COMP_SCENES` and the manager's by
/// `COMP_POSIX_MANAGERS` alone; no process of POSIX injects events.
pub fn comp_mark(client: &Record, service: &[u8]) -> Option<u64> {
    if service != b"gpu" {
        return None;
    }
    if COMP_SCENES.contains(&client.name) {
        return Some(COMP_SCENE_MARK);
    }
    if client.is_posix() {
        return COMP_POSIX_MANAGERS
            .contains(&client.name)
            .then_some(COMP_MANAGER_MARK);
    }
    if COMP_MANAGERS.contains(&client.name) {
        Some(COMP_MANAGER_MARK)
    } else if COMP_INJECTORS.contains(&client.name) {
        Some(COMP_INPUT_MARK)
    } else {
        None
    }
}

/// Only the RAM service receives the named-pipe broker authority.
pub fn fifo_broker_grant(client: &Record, service: &[u8]) -> bool {
    client.name == RAM_SERVICE
        && !client.is_client()
        && !client.is_posix()
        && service == PIPE_SERVICE.as_bytes()
}

/// These connections obtain roots for loaders at service startup.
/// Processes keeps these endpoints solely to give narrowed loader copies.
pub fn loader_grant(client: &str, service: &[u8]) -> bool {
    client == PROCESS_SERVICE
        && (service == RAM_SERVICE.as_bytes() || service == CLOCK_SERVICE.as_bytes())
}
/// The name of the POSIX process service (spec 2, section 3.1). A record
/// that connects to it is a POSIX process: init takes no CONNECT to it and
/// loads no program for it; the service takes the record with ADOPT,
/// creates and loads the process itself, and gives init the session of
/// its record with ADOPTED, which init puts in the process's start data
/// under this name (serve.rs); the service pays for the process. Init
/// never sends the service a request (spec 6.7).
pub const PROCESS_SERVICE: &str = "posix";
/// The name of the record that may ask init to stop the system (proto_init
/// SHUTDOWN, serve.rs). A table that has it makes it a native service
/// (`check_power`): the start channel of a POSIX record carries TRANSFER, and a
/// process of the process service could hand it to another.
pub const POWER_SERVICE: &str = "power";
/// The services init gives a notary session of the process service on
/// CONNECT (proto_process::NOTARY): through it they ask who a client is
/// (Vouch) and map the page of the credentials generations (Register).
pub const VOUCHERS: &[&str] = &[
    "clock",
    RAM_SERVICE,
    TERMINAL_SERVICE,
    PIPE_SERVICE,
    NET_SERVICE,
    ENTROPY_SERVICE,
    PACKAGE_SERVICE,
    DATA_SERVICE,
    LAYER_SERVICE,
    PIN_SERVICE,
];
/// The vouchers whose notary session may tell the process service that a
/// file is set-ID (proto_process SetId, spec 2, 3.2): the file services.
pub const SET_ID_VOUCHERS: &[&str] = &[RAM_SERVICE];
/// The package service: it attaches the packages of its store as layers of the RAM file
/// service, asks the process service who a client is (a notary session), and gets the boot
/// image to read the packages the image holds.
pub const PACKAGE_SERVICE: &str = "pkgd";
/// The service of the pins of the Raspberry Pi 5's header (services/gpio).
pub const PIN_SERVICE: &str = "gpio";

/// The power service of the radio chip (services/radio-power), which init tells the die of the
/// board (`die::d0`) in one byte after its arguments.
pub const RADIO_SERVICE: &str = "radio-power";

/// The label mark of the session that `client` gets by asking for `service`: the power service
/// of the radio chip gives the line of one half to the record of its driver alone.
pub fn radio_mark(client: &Record, service: &[u8]) -> Option<u64> {
    if service != RADIO_SERVICE.as_bytes() || client.is_posix() {
        return None;
    }
    match client.name {
        "bthci" => Some(proto_radio::BT_MARK),
        "wlan" => Some(proto_radio::WLAN_MARK),
        _ => None,
    }
}
/// The name of the terminal service (5f): its notary session may send
/// TtySignal, SetCtty and DropCtty (proto_process::TERMINAL).
pub const TERMINAL_SERVICE: &str = "tty";
/// The services that send their root to the process service with Register
/// (proto_process::ROOT_MARKS), each with the mark init gives its notary
/// session and no other entry: the terminal, channel, network, entropy, data and package
/// services.
pub const ROOT_SERVICES: &[(&str, u64)] = &[
    (TERMINAL_SERVICE, proto_process::TERMINAL),
    (PIPE_SERVICE, proto_process::PIPE),
    (NET_SERVICE, proto_process::NET),
    (ENTROPY_SERVICE, proto_process::ENTROPY),
    (DATA_SERVICE, proto_process::DATAFS),
    (PACKAGE_SERVICE, proto_process::PKG),
    (LAYER_SERVICE, proto_process::LAYER),
    (PIN_SERVICE, proto_process::GPIO),
];

/// The label mark of the notary session of the voucher `name`: NOTARY, with
/// SET_ID for the file services and the mark of its root for the services
/// of ROOT_SERVICES. Nothing but this function grants a mark.
pub fn notary_mark(name: &str) -> u64 {
    let mut mark = proto_process::NOTARY;
    if SET_ID_VOUCHERS.contains(&name) {
        mark |= proto_process::SET_ID;
    }
    if let Some((_, root)) = ROOT_SERVICES.iter().find(|(service, _)| *service == name) {
        mark |= root;
    }
    mark
}
/// The name of the identity session of a POSIX process in its start data
/// (spec 2, 3.1): the process gives copies of it to the services it asks
/// something of, which ask the process service who it is.
pub const IDENTITY_SESSION: &str = "posix-id";
/// The lines a binding takes: the shared lines of the GIC (spec 9).
pub const SHARED_LINES: RangeInclusive<u32> = 32..=1019;

/// What a record is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Registers its channel, sends heartbeats under this watchdog, and
    /// serves the records that connect to it.
    Service(Watch),
    /// Neither registers nor sends heartbeats, and no record connects to
    /// it.
    Client,
}

/// Whether init starts a record again after its instance ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Restart {
    Always,
    /// The record ends with its instance.
    Never,
}

/// A device window init makes for a service and gives it in the reply to
/// its REGISTER, under `name`: `len` bytes of physical memory from `base`.
/// The service's copy has MAP_READ, MAP_WRITE and TRANSFER, and DUPLICATE
/// as well when `duplicate`: the network service hands copies of the
/// window of its second device to the program that claims it, one after
/// another, and keeps its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    pub name: &'static str,
    pub base: u64,
    pub len: u64,
    pub duplicate: bool,
    /// The window maps its pages write-combined (abi::WINDOW_WRITE_COMBINE, kernel
    /// decision llq, 2026-12-18): only over a BAR the function declares prefetchable
    /// (`At::Bar`; `resolve` leaves the window out of a record whose BAR is not, and the
    /// service runs without it) and with no `DUPLICATE`. Init makes it for the instance in
    /// its start data, under its name, with the device of MSI of the record's function
    /// (`MSI`): neither goes in the reply to REGISTER, whose room is `START_NAMES`.
    pub write_combine: bool,
    /// Where `base` counts from.
    pub at: At,
}

/// How a window finds its place. `Fixed` windows lie where `base` says. The
/// other forms name a PCI function, which init finds when it starts
/// (`resolve`): the `index`-th function in the order of the walk of the buses
/// whose vendor and device are `id` (`vendor << 16 | device`), and the
/// window takes the place the firmware gave it, so that no table holds an
/// address the firmware chose. For them `len` is the bytes the record
/// wants (the BAR measured at start must hold them).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum At {
    Fixed,
    /// A fixed window that init keeps: the instance is given none, and it takes no room in the reply
    /// to REGISTER. The gates and the confirmations of the record's writes read through it
    /// (`Gate`, `Confirm`): a service is not handed the registers of a bridge to know that its device
    /// may be reached.
    Kept,
    /// `base` is the offset in BAR `bar` of the function; the window is
    /// `base` bytes past the BAR as the firmware set it, plus the platform's
    /// shift for the kind of the BAR.
    Bar {
        id: u32,
        index: u8,
        bar: u8,
    },
    /// As `Bar`, and the window runs from `base` to the end of the BAR as the
    /// walk measures it; `len` is the least the record wants. For a BAR whose
    /// size depends on the instance type.
    BarWhole {
        id: u32,
        index: u8,
        bar: u8,
    },
    /// The page of the function's configuration in ECAM; `base` is 0 and
    /// `len` one page.
    Config {
        id: u32,
        index: u8,
    },
    /// The whole pages of the MSI-X table of the function, in the BAR its capability names
    /// (`resolve`); `base` is 0 and `len` one page. The record has no such window where the
    /// function has no capability, where another window of the record holds the pages, or
    /// where the capability names no range that a window may cover.
    MsixTable {
        id: u32,
        index: u8,
    },
    /// The same for the pending bit array.
    MsixPba {
        id: u32,
        index: u8,
    },
    /// What `resolve` makes of the two above: `base` and `len` are the pages it found.
    MsixFound,
    /// The frame buffer the device tree names (`init::framebuffer`); `base` and `len` are 0 and
    /// the window is write-combined. Init makes it for the start data, in the length the
    /// picture takes, and puts what it read in the arguments of the record
    /// (`textscreen::handoff`). The record has no such window when the tree names no buffer.
    Framebuffer,
}

impl Window {
    /// A window at `base`.
    pub const fn fixed(name: &'static str, base: u64, len: u64, duplicate: bool) -> Window {
        Window {
            name,
            base,
            len,
            duplicate,
            write_combine: false,
            at: At::Fixed,
        }
    }
}

/// An interrupt binding init makes for a service through its registered
/// channel and gives it in the reply to its REGISTER, under `name`. `line`
/// is a shared line, or an event of the MSI device of a PCI function
/// (`Binding::msi`): init makes that device once a record (msi_create on
/// the function's RID, as many events as the record binds) and binds the
/// event, whose LPI is edge-triggered and has no mask in the kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    pub name: &'static str,
    pub line: u32,
    /// Edge-triggered; level-triggered otherwise.
    pub edge: bool,
    /// The function whose RID an MSI binding takes (`Binding::msi_of`): the
    /// `index`-th function with PCI id `id`, which init finds when it starts.
    pub of: Option<(u32, u8)>,
}

/// The mark of a `line` that names an MSI event: the RID of the function
/// in bits 23:8 and the event in bits 7:0.
pub const MSI_EVENT: u32 = 1 << 31;

impl Binding {
    /// The binding `name` of event `event` of the function `rid`.
    pub const fn msi(name: &'static str, rid: u32, event: u32) -> Binding {
        assert!(rid <= 0xFFFF && event < abi::MAX_MSI_EVENTS as u32);
        Binding {
            name,
            line: MSI_EVENT | rid << 8 | event,
            edge: false,
            of: None,
        }
    }

    /// The binding `name` of event `event` of the function the table names
    /// by its PCI id and index (`At::Bar`): init puts its RID in when it
    /// starts, from the walk of the buses.
    pub const fn msi_of(name: &'static str, id: u32, index: u8, event: u32) -> Binding {
        Binding {
            of: Some((id, index)),
            ..Binding::msi(name, 0, event)
        }
    }

    /// The function's RID and the event, for a binding of an MSI event.
    /// Bits 30:24 are clear and the event below abi::MAX_MSI_EVENTS.
    pub const fn event(&self) -> Option<(u32, u32)> {
        let event = self.line & 0xFF;
        if self.line & 0xFF00_0000 != MSI_EVENT || event as u64 >= abi::MAX_MSI_EVENTS {
            return None;
        }
        Some(((self.line >> 8) & 0xFFFF, event))
    }
}

/// The events of the MSI device of function `rid` that `r` binds: the
/// count msi_create takes.
pub fn msi_events(r: &Record, rid: u32) -> u32 {
    let of_rid = |b: &&Binding| b.event().is_some_and(|(at, _)| at == rid);
    r.bindings.iter().filter(of_rid).count() as u32
}

/// A contiguous DMA object init makes for each instance of a driver (spec
/// 7.3; spec 2, section 4) and gives it in its start data under `name`,
/// its physical address first in the own arguments: `size` bytes, a power
/// of two of pages up to abi::MAX_CONTIGUOUS_PAGES, uncached in every
/// mapping when `uncached`. Init keeps a handle of its own until the
/// instance ended and its device stopped (`quiesce`). The instance's copy
/// has MAP_READ, MAP_WRITE and TRANSFER, and DUPLICATE as well when
/// `duplicate`: the display service hands copies of its buffer with fewer
/// rights to the owner of the screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dma {
    pub name: &'static str,
    pub size: u64,
    pub uncached: bool,
    pub duplicate: bool,
}

/// A write of `bits` bits, 8 or 32, init makes through a window of its own
/// over the window `window` of the record, at byte `offset`, aligned to
/// its width, once an instance ended and before its DMA objects go; init
/// reads the register back until its bits `settled` show `value`, at most
/// worker::SETTLE_READS times, and the stop failed otherwise. A write
/// with `only_if` goes only while that register shows one of its bits; it
/// is skipped otherwise. In their order the writes stop the device's DMA:
/// for a Virtio PCI function a reset (`device_status` 0, which reads 0
/// once done) only while the function decodes its BARs, then its command
/// word 0 (no decoding, no bus mastering). A function that does not decode
/// reads 0xff in BAR 0 and drops the write, and it runs no queue: its
/// driver sets queues up only once decoding is on, and every stop before
/// reset the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Write {
    pub window: &'static str,
    pub offset: u64,
    pub bits: u8,
    pub value: u32,
    /// The bits of the register that must read back as `value` (0: no read-back,
    /// for a register that does not hold what is written).
    pub settled: u32,
    pub only_if: Option<Gate>,
    /// A register that must show a state before the next write goes: the device's
    /// own acknowledgement of this one.
    pub confirm: Option<Confirm>,
}

/// A 32-bit register read through the record's window `window` at word `offset`
/// until its bits `mask` show `value`, at most worker::SETTLE_READS times; the
/// stop failed otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Confirm {
    pub window: &'static str,
    pub offset: u64,
    pub mask: u32,
    pub value: u32,
    /// The device names the time this takes (RTD3E of an NVMe controller for its shutdown):
    /// the wait follows it (`device::confirm_deadline`).
    pub named: bool,
    /// The register is `CSTS` of an NVMe controller: all ones says the device is gone, and
    /// `CSTS.CFS` that it has failed (`device::wait_confirm`).
    pub csts: bool,
}

/// A 32-bit register a Write depends on: at word `offset` of the record's
/// window `window`, read through init's own window; the write goes while
/// its value has a bit of `bits`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gate {
    pub window: &'static str,
    pub offset: u64,
    pub bits: u32,
    /// Words of the same page of the window that must stand as well, looked at only when the bit
    /// is there: where a bridge leads, for a device behind it (stafeto#1800).
    pub stands: &'static [Stands],
}

/// A word at `offset` whose bits `mask` are `value`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stands {
    pub offset: u64,
    pub mask: u32,
    pub value: u32,
}

impl Gate {
    /// Whether the write goes, by the words `read` gives for their offsets in the window.
    pub fn open(&self, mut read: impl FnMut(u64) -> u32) -> bool {
        read(self.offset) & self.bits != 0
            && (cfg!(feature = "break-gate-window-blind")
                || self
                    .stands
                    .iter()
                    .all(|s| read(s.offset) & s.mask == s.value))
    }
}

/// The share of a CPU the budgets of the records above `levels::SERVICE_LOW` may take together,
/// in parts per million: the sum of their C/T on a CPU, with the reserve of that CPU, is at most
/// this (spec 8). It protects the levels at 33 and above, the ones with work that has deadlines:
/// the three general services work at level 32 once their budget is spent (`ramfs::SERVICE_LOW`),
/// so this cap promises the programs' levels nothing. A budget of a record at level 32 or below
/// takes no time from the levels at 33 and above and counts against `LOW_BUDGET_SHARE_MAX_PPM`.
/// The line stands at 32 for that reason. To make a table fit, a budget is cut or moved; a cap
/// changes only by a decision with a response analysis.
pub const BUDGET_SHARE_MAX_PPM: u64 = 750_000;

/// The share of a CPU the budgets of the records at levels 2 to `levels::SERVICE_LOW` may take
/// together (`cwrelay` 2 %, `traced` 1 % and `datakey` 1 % in the tables of the network service on
/// AWS; `rp1` 1 % on the Pi 5): such a budget
/// runs above programs, and without a cap of its own a table could take their CPU whole. Level 1
/// is below every program and is not counted.
pub const LOW_BUDGET_SHARE_MAX_PPM: u64 = 40_000;

/// What the budgets of CPU 0 leave free of `BUDGET_SHARE_MAX_PPM` for the budgets the table
/// does not have yet: none. The process, clock and entropy services took the 3 % that stood
/// here, so the budgets of the fullest table take 75 % of CPU 0 and the work no budget covers
/// (the kernel, the interrupts, the drivers, init, the levels above the budgets) keeps 25 %.
pub const CPU0_RESERVE_PPM: u64 = 0;

/// What the budgets of CPU 1 leave free of `BUDGET_SHARE_MAX_PPM` for the budgets the table
/// does not have yet: the data thread of the layer service first (3 %). The sum of the table's
/// budgets on CPU 1 and this is at most the limit, so a budget added later for either finds its
/// room.
pub const CPU1_RESERVE_PPM: u64 = 30_000;

/// A time budget of one thread of a record (spec 8, `budget_create`):
/// init makes it on `cpu` with the system resource's right `BUDGET`, and
/// gives it to each instance of the record in its start data under `name`;
/// the service binds it to its own thread (`rt::sys::thread_bind_budget`).
/// The thread may run `c_ns` of each `t_ns` at its own level, and works at
/// level `low` once that is spent, until the next replenishment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    pub name: &'static str,
    pub cpu: u8,
    pub c_ns: u64,
    pub t_ns: u64,
    pub low: u8,
}

impl Budget {
    /// The budget `name` of the thread whose row in `levels` has `budget`.
    pub const fn of(name: &'static str, budget: levels::Budget) -> Budget {
        Budget {
            name,
            cpu: budget.cpu,
            c_ns: budget.c_ns,
            t_ns: budget.t_ns,
            low: budget.low,
        }
    }

    /// Whether the budget takes a share of its CPU from the levels below it. A record at level 1
    /// (`cwrelay` in the break `break-cwrelay-floor`) has no level below it: its budget accounts and demotes it from a level a
    /// request lent it to 1, and the share check leaves it out. At any other level a budget
    /// whose `low` is the record's level would never demote and would take what it likes, so the
    /// table check refuses it (`check_budgets`).
    pub const fn takes_share(&self, priority: u8) -> bool {
        priority != 1
    }

    /// The share of its CPU the budget takes, in parts per million, rounded up.
    pub const fn share_ppm(&self) -> u64 {
        (self.c_ns * 1_000_000).div_ceil(self.t_ns)
    }
}

/// The thread numbers and the timer places a record has of its own (spec
/// 7.5, process_create x6 and x7), taken off init's: a record with none
/// pays from init's own, which every record of the table shares. A share of
/// either is a share of both, as the call has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shares {
    pub threads: u32,
    pub timers: u32,
}

impl Shares {
    /// No share of its own.
    pub const CREATOR: Shares = Shares {
        threads: 0,
        timers: 0,
    };
}

/// The share of the process service: its POSIX processes pay from it, a
/// child of the service draws on it and the processes of the table that
/// are not the service's cannot run it dry. 768 thread numbers cover 248
/// processes of one thread each and a process of 128 threads beside them.
pub const POSIX_SHARES: Shares = Shares {
    threads: 768,
    timers: 6144,
};
/// The thread numbers and timer places init keeps for itself (its two
/// threads and a timer for each record) and for the records with no share
/// of their own: the shares of the table add up to the system's 1 024 and
/// 8 192 less these.
pub const INIT_KEEP_THREADS: u32 = 128;
pub const INIT_KEEP_TIMERS: u32 = 1024;
/// The system's thread numbers and timer places, init's shares at its start.
pub const SYSTEM_THREADS: u32 = abi::SYSTEM_THREADS;
pub const SYSTEM_TIMERS: u32 = abi::MAX_SYSTEM_TIMERS;

/// The CPUs of the services and the drivers (SMP decision): the first two.
/// The programs of the shell have every CPU (`ALL_CPUS`). A record of a task
/// of realtime that needs a CPU of its own names it.
pub const GENERAL_CPUS: u64 = 0b0011;
/// The CPUs of the network service: those of the services (`GENERAL_CPUS`), CPUs 0 and 1. It
/// runs one stack instance on each CPU of its mask; the thread of the line's interrupts and
/// the first instance stand on the boot CPU, where every shared interrupt line is delivered; the
/// service has no thread on CPUs 2 and up.
pub const NETD_CPUS: u64 = GENERAL_CPUS;
/// The CPUs of the shell, its processes and the network service in the image of
/// the measurement of stage P7 (`bench::BENCH_VZ_TABLE`): all four, as the
/// Linux guest it is measured against has them. No table but `bench.rs` names
/// this constant.
pub const BENCH_CPUS: u64 = 0b1111;
/// The CPUs of the shell's processes in the pinned variant of that image
/// (`bench::BENCH_PINNED_VZ_TABLE`): CPUs 1 to 3, so that no worker of nginx
/// shares the CPU of the network service.
pub const BENCH_PINNED_CPUS: u64 = 0b1110;
/// Every CPU that is up: a record with it is cut to the CPUs the machine
/// has (the process service has them all, to give its processes the CPUs
/// they may use).
pub const ALL_CPUS: u64 = u64::MAX;

/// The least mode of the system a record starts in (`safe.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Safety {
    /// The normal mode alone.
    No,
    /// The safe mode as well.
    Network,
    /// Every mode, the console alone among them.
    Console,
}

/// A record of the table (spec 13.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub name: &'static str,
    /// The program's name in the boot image.
    pub program: &'static str,
    pub kind: Kind,
    /// The base priority of its first thread, and its ceiling.
    pub priority: u8,
    pub ceiling: u8,
    /// In bytes, whole pages.
    pub quota: u64,
    pub handle_limit: u32,
    pub restart: Restart,
    /// A copy of the system resource with DEBUG and TRANSFER in its start
    /// data, under the name `console`.
    pub console: bool,
    /// A copy of the system resource with KSTATS and TRANSFER in its start
    /// data, under the name `log`: the console's driver reads the kernel
    /// log with it (spec 13.3, 16.3).
    pub log: bool,
    /// Gives the shell a KSTATS resource for non-destructive tracing.
    pub trace: bool,
    #[cfg(feature = "timeline")]
    pub timeline: Option<TimelineRole>,
    pub windows: &'static [Window],
    pub bindings: &'static [Binding],
    /// The services it may connect to, by name.
    pub connects: &'static [&'static str],
    /// Its own arguments (proto_init::ServiceArgs), after the physical
    /// addresses of its DMA objects, 8 bytes each.
    pub args: &'static [u8],
    /// The DMA objects of each of its instances.
    pub dma: &'static [Dma],
    /// The pin holders init makes for each instance and gives under
    /// `holders::PIN_HOLDER_NAMES` (kernel decision of 2027-01-02):
    /// `PIN_HOLDERS_MAX` at most.
    pub pin_holders: u8,
    /// The writes that stop its device once an instance ended.
    pub quiesce: &'static [Write],
    /// The writes init applies before each load of an instance, in their order:
    /// what a stop undoes, such as the command word of a function the stop
    /// cleared.
    pub start: &'static [Write],
    /// The writes that go after `quiesce` even when a step of it did not settle
    /// or confirm: what must hold whatever the device did, such as bus
    /// mastering off.
    pub release: &'static [Write],
    /// A driver of a device that masters the bus with no SMMU between
    /// them: it can write any memory, so it is in the trusted base (spec
    /// 9; spec 2, section 4). Only such a record has DMA objects.
    pub trusted: bool,
    /// The first POSIX process, whose record the process service gives
    /// root credentials (spec 2, section 3.1); one record at most, a POSIX
    /// process. The others init starts have none, and their children
    /// inherit by the rules of setuid.
    pub root: bool,
    /// The thread numbers and timer places of its own (`Shares::CREATOR`
    /// for none).
    pub shares: Shares,
    /// The CPUs its threads run on (process_create x8): init cuts it to
    /// the CPUs that are up (`on_cpus`); the POSIX processes of a record
    /// inherit it through the process service.
    pub cpus: u64,
    /// The services whose READY the record waits for before it starts
    /// (spec 5, section 4; `waits.rs`): at most `WAITS_MAX` (3), each a service
    /// of the table with no waits of its own.
    pub waits: &'static [Wait],
    /// The time budgets of its threads (`Budget`): init makes them on the
    /// CPUs of the record that are up, for each instance.
    pub budgets: &'static [Budget],
    /// The level the threads of the record without a budget work at, at most
    /// (process_create x2, bits 8-15; kernel spec 8): 0 for the ceiling. A thread of
    /// the record before it binds its budget, and the threads that have none, never run
    /// above it, so a service whose request thread does not bind (or whose helper threads
    /// have no budget) leaves the levels above `free` alone. A record with budgets has
    /// it below its level and a record without budgets has 0 (`check_free`).
    pub free: u8,
    /// A service that ends with `code` this many times in a row, each instance of them having lived
    /// less than `healthy_ns` (the third number: an instance that lived it or longer ran healthy and
    /// starts the count again), is marked broken at once, whatever
    /// else its failures are (`restart::Failures::failed_with`): the exit code of a failure that
    /// restarting repeats (the data file service's stuck exit, whose restart mounts the same
    /// damaged volume again). `None` for every other record.
    pub broken_after: Option<(u64, u32, u64)>,
    /// An exit with this code tells that a service the record depends on ended, and the record
    /// follows it (the layer service ends with the code 6 when the data file service goes). The
    /// failure restarts the record after the pause but is not one of the BREAK_AFTER failures within
    /// WINDOW_NS: the end that caused it is counted for the other service. The launcher of the
    /// Pi 5 names the code 0, the `exit` of its console shell. `None` for every other record.
    pub follows_exit: Option<u64>,
    /// The highest level of the threads of the record that call services (the services it
    /// `connects` to), counting the calls a thread makes when it starts (a service starts again
    /// when it fails): 0 for the ceiling, the level a thread may be raised to. A record whose
    /// thread above this level calls no service (the switch of the network service) names the
    /// lower level, and rule 6.6 holds its services to that: the base of a service is not below
    /// the `calls_at` of any client (`check`). The table cannot see the code: the statement of the
    /// network service is held by the text test `the_switch_thread_calls_no_service`
    /// (xtask/src/levels_doc.rs), which fails when a module that runs on the switch's thread
    /// calls a service.
    pub calls_at: u8,
    /// The one service the threads of a record in the band of the real-time programs call from their
    /// levels there; its other services they call at `calls_at`, 31 at most. `None` for a record
    /// that makes no call from the band.
    pub band_calls: Option<&'static str>,
    /// The alias of the device tree that names the Ethernet controller of the record, `ethernet0`
    /// for one: init appends the 6 bytes of its address (`ethernet::address`) to the arguments
    /// of each instance, after `args`, zeros when the tree gives none. `None` for a record that
    /// gets no address.
    pub mac_alias: Option<&'static str>,
    /// The record gets the public key of the user from the command line, when there is a well
    /// formed one (`ssh_key`): init appends `ssh-ed25519 AAAA...` and a zero byte to the
    /// arguments of each instance, one more argument of a POSIX program.
    pub ssh_key: bool,
    /// The modes of the system the record starts in (`safe.rs`).
    pub safe: Safety,
    /// The system cannot go on without the record: when it is never restarted and stays silent,
    /// a release image keeps it and the AWS image resets the machine (`watch::Watched::silence`).
    /// Any other is kept for the same time and then killed.
    pub essential: bool,
}

impl Record {
    /// The level the rule 6.6 holds the services of the record to: `calls_at`, the ceiling when it
    /// is 0.
    pub const fn calls_level(&self) -> u8 {
        if self.calls_at == 0 || cfg!(feature = "break-calls-at-ignored") {
            self.ceiling
        } else {
            self.calls_at
        }
    }
}

/// A service a record waits for: its name, and how long the record waits at
/// most before it starts all the same, in milliseconds (1 to `WAIT_MAX_MS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wait {
    pub service: &'static str,
    pub deadline_ms: u32,
}

/// The waits of one record at most.
pub const WAITS_MAX: usize = 3;
/// The longest deadline of a wait, in milliseconds.
pub const WAIT_MAX_MS: u32 = 210_000;

/// `cpus` cut to the CPUs that are up (the mask `up`): a record whose mask
/// names none of them gets all that are up, and `false` says that was so.
pub fn on_cpus(cpus: u64, up: u64) -> (u64, bool) {
    match cpus & up {
        0 => (up, false),
        mask => (mask, true),
    }
}

/// The CPU the first thread of an instance is asked for (the loader's
/// `Params::cpu`: 0 for none, else the CPU plus one) when its mask is `mask`:
/// the driver of the console and its log (`log`) goes to CPU 1 when the mask
/// has it, and every other instance, or one whose mask lacks CPU 1, is asked
/// for none, so that the kernel puts it on the CPU of the caller or the
/// lowest of the mask. An explicit CPU outside the mask is ACCESS_DENIED.
pub fn first_cpu(log: bool, mask: u64) -> u8 {
    // The probe of a held CPU (`probe-rp1-cpu1`) keeps the console driver away from CPU 1, which it
    // holds: the lines of the run have to come out.
    if log && mask & 0b0010 != 0 && !cfg!(feature = "probe-rp1-cpu1") {
        2
    } else {
        0
    }
}

/// The CPU a budget of `record` is made on for an instance with the mask `mask` of CPUs that are
/// up: the table's CPU for every record but the console driver. The driver (the record with `log`)
/// stands on the CPU `first_cpu` asks for, CPU 1 on a machine that has it, and a budget binds only
/// to a thread of its own CPU (thread_bind_budget answers INVALID_ARGS otherwise), so its budget
/// is made where the thread is: CPU 1 when `first_cpu` asks for it, else the lowest CPU of the
/// mask, where the loader leaves a thread it was asked nothing for.
pub fn budget_cpu(log: bool, mask: u64, table_cpu: u8) -> u8 {
    if !log {
        return table_cpu;
    }
    match first_cpu(log, mask) {
        0 => {
            if mask == 0 {
                table_cpu
            } else {
                mask.trailing_zeros() as u8
            }
        }
        asked => asked - 1,
    }
}

impl Record {
    /// A record of nothing: the filler of the buffers of a resolved table.
    pub const EMPTY: Record = Record {
        name: "",
        program: "",
        kind: Kind::Client,
        priority: 1,
        ceiling: 1,
        quota: MIN_QUOTA,
        handle_limit: 1,
        restart: Restart::Never,
        console: false,
        log: false,
        trace: false,
        #[cfg(feature = "timeline")]
        timeline: None,
        windows: &[],
        bindings: &[],
        connects: &[],
        args: &[],
        dma: &[],
        pin_holders: 0,
        quiesce: &[],
        start: &[],
        release: &[],
        trusted: false,
        root: false,
        shares: Shares::CREATOR,
        cpus: 1,
        waits: &[],
        budgets: &[],
        free: 0,
        broken_after: None,
        safe: crate::table::Safety::No,
        follows_exit: None,
        calls_at: 0,
        band_calls: None,
        mac_alias: None,
        ssh_key: false,
        essential: true,
    };

    /// The watchdog of a service; None for a client.
    pub const fn watch(&self) -> Option<Watch> {
        match self.kind {
            Kind::Service(w) => Some(w),
            Kind::Client => None,
        }
    }

    pub const fn is_client(&self) -> bool {
        matches!(self.kind, Kind::Client)
    }

    /// Whether it is a POSIX process: it connects to PROCESS_SERVICE.
    pub fn is_posix(&self) -> bool {
        self.connects.contains(&PROCESS_SERVICE)
    }
}

/// The place in `table` of the record named `name`.
pub fn find(table: &[Record], name: &[u8]) -> Option<usize> {
    table.iter().position(|r| r.name.as_bytes() == name)
}

/// The order to start the records of a table in, by their places.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Order {
    places: [usize; MAX_RECORDS],
    len: usize,
}

impl Order {
    pub fn as_slice(&self) -> &[usize] {
        &self.places[..self.len]
    }
}

/// A cycle of connections in `table`: the places of its records, the
/// first again at its end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cycle<'a> {
    table: &'a [Record],
    places: [u8; MAX_RECORDS + 1],
    len: usize,
}

impl Cycle<'_> {
    /// The names of the records of the cycle, in its order.
    pub fn names(&self) -> impl Iterator<Item = &'static str> + '_ {
        let places = self.places[..self.len].iter();
        places.map(|&p| self.table[usize::from(p)].name)
    }
}

/// Why `check` refused a table; `Display` gives the reason init prints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableError<'a> {
    #[cfg(feature = "timeline")]
    MultipleReaders,
    TooMany {
        count: usize,
    },
    /// Record `place` has a name that is not 1 to 16 bytes, none zero.
    Name {
        place: usize,
    },
    Repeated {
        name: &'static str,
    },
    Unknown {
        record: &'static str,
        to: &'static str,
    },
    ToClient {
        record: &'static str,
        to: &'static str,
    },
    Cycle(Cycle<'a>),
    BelowClient {
        service: &'static str,
        priority: u8,
        client: &'static str,
        ceiling: u8,
    },
    Levels {
        record: &'static str,
        priority: u8,
        ceiling: u8,
    },
    CallsAt {
        record: &'static str,
        calls_at: u8,
        priority: u8,
        ceiling: u8,
    },
    Watchdog {
        record: &'static str,
        watch: Watch,
    },
    ClientObjects {
        record: &'static str,
    },
    Objects {
        record: &'static str,
        count: usize,
    },
    /// More pin holders than `holders::PIN_HOLDERS_MAX`.
    PinHolders {
        record: &'static str,
        count: u8,
    },
    /// More names in the start data than START_DATA_MAX.
    StartNames {
        record: &'static str,
        count: usize,
    },
    ObjectName {
        record: &'static str,
        name: &'static str,
    },
    Window {
        record: &'static str,
        name: &'static str,
    },
    Line {
        record: &'static str,
        line: u32,
    },
    Args {
        record: &'static str,
        len: usize,
    },
    HandleLimit {
        record: &'static str,
        limit: u32,
    },
    Quota {
        record: &'static str,
        quota: u64,
    },
    /// A DMA object of a record that is no trusted service, or of a size
    /// no contiguous object has, or a name that is no name.
    Dma {
        record: &'static str,
        name: &'static str,
    },
    /// A write that names no window of the record, or lies past it or off
    /// a word.
    Quiesce {
        record: &'static str,
        window: &'static str,
    },
    /// Root for a record that is no POSIX process, or for a second one.
    Root {
        record: &'static str,
    },
    /// Explicit shares that add up to more than init can give, or a share
    /// of one kind without the other.
    Shares {
        threads: u64,
        timers: u64,
    },
    /// A record with an empty CPU mask, or a POSIX process with CPUs the
    /// process service lacks.
    Cpus {
        record: &'static str,
    },
    /// A second layer client, or one that is a POSIX process or does not connect to the RAM
    /// service.
    Layers {
        record: &'static str,
    },
    /// A wait for a record that does not exist, is a client, waits itself or
    /// is the record, a deadline outside 1 to WAIT_MAX_MS ms, or more than
    /// WAITS_MAX waits.
    Waits {
        record: &'static str,
        service: &'static str,
    },
    /// A budget with a name that is no name or comes twice (or is the name of
    /// another object of the record), a C under `abi::MIN_BUDGET_NS` or above
    /// T, a T under `abi::MIN_PERIOD_NS` or above `abi::MAX_PERIOD_NS`, a `low` outside 1 to the record's
    /// priority, or a CPU past the eight.
    Budget {
        record: &'static str,
        name: &'static str,
    },
    /// The budgets of the table take more than BUDGET_SHARE_MAX_PPM of a CPU
    /// together.
    BudgetShare {
        cpu: u8,
        ppm: u64,
    },
    /// The budgets of the records at levels 2 to 32 take more than LOW_BUDGET_SHARE_MAX_PPM of a
    /// CPU together.
    LowBudgetShare {
        cpu: u8,
        ppm: u64,
    },
    /// A `free` above the record's ceiling, a `free` that is set on a record without
    /// budgets, or, for a record with budgets, a `free` that is set and not below the
    /// record's priority (it would hold no thread down).
    Free {
        record: &'static str,
    },
    /// A record with a ceiling in the band of the real-time programs breaks one of its rules.
    Band {
        record: &'static str,
        rule: BandRule,
    },
    /// The record named POWER_SERVICE is a client or a POSIX process.
    Power {
        record: &'static str,
    },
}

/// The rules of a record whose ceiling is in the band (levels 59 to 61).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BandRule {
    /// It is no POSIX program: their ceiling is `levels::POSIX_CEILING`.
    Posix,
    /// It has a budget: a thread that runs there without one takes the CPU from the services.
    Budget,
    /// Its base is in the band: the event that gives a budget back stands at the base level.
    Base,
    /// `free` is 1 to 31: a thread with no budget stays among the programs.
    Free,
    /// `low` is 31 at most for a client and 32 for a service.
    Low,
    /// `calls_at` is 1 to 31: a call from the band waits for every level between the service and
    /// the band, since the kernel lends a service a level up to its ceiling alone.
    CallsAt,
    /// Its one CPU is that of its budgets: a thread of a service that hangs in the band holds down
    /// the thread beside it that sends the heartbeats, and init ends the service.
    Cpu,
    /// `band_calls` is a client's of the band and names a service it connects to, whose base is not
    /// below the client's ceiling and whose CPU is the client's.
    Service,
    /// Its CPU is not that of the network service's switch, which has 1 ms for each period.
    Switch,
}

impl BandRule {
    const fn words(self) -> &'static str {
        match self {
            BandRule::Posix => "it is a POSIX program",
            BandRule::Budget => "it has no budget",
            BandRule::Base => "its base priority is below them",
            BandRule::Free => "its `free` is not from 1 to 31",
            BandRule::Low => "the `low` of a budget is above 31, or above 32 for a service",
            BandRule::CallsAt => "its `calls_at` is not from 1 to 31",
            BandRule::Cpu => "its CPUs are more than the one of its budget",
            BandRule::Service => {
                "calls from there: they are a client's of the band, to one service of the band at its level or above on its CPU"
            }
            BandRule::Switch => "its budget is on the CPU of the network service's switch",
        }
    }
}

impl fmt::Display for TableError<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            #[cfg(feature = "timeline")]
            TableError::MultipleReaders => f.write_str("multiple timeline readers"),
            TableError::TooMany { count } => {
                write!(f, "{count} records, at most {MAX_RECORDS}")
            }
            TableError::Name { place } => {
                write!(f, "record {place} has no name of 1 to 16 bytes, none zero")
            }
            TableError::Repeated { name } => write!(f, "the name {name} comes twice"),
            TableError::Unknown { record, to } => {
                write!(f, "{record} connects to {to}, which is no record")
            }
            TableError::ToClient { record, to } => {
                write!(f, "{record} connects to {to}, a client")
            }
            TableError::Cycle(cycle) => {
                write!(f, "the connections make a cycle:")?;
                for (i, name) in cycle.names().enumerate() {
                    let arrow = if i == 0 { "" } else { " ->" };
                    write!(f, "{arrow} {name}")?;
                }
                Ok(())
            }
            TableError::BelowClient {
                service,
                priority,
                client,
                ceiling,
            } => write!(
                f,
                "{service} at priority {priority} is below the ceiling {ceiling} of its client {client}"
            ),
            TableError::CallsAt {
                record,
                calls_at,
                priority,
                ceiling,
            } => write!(
                f,
                "{record} says its threads call services at {calls_at}: a level from its priority {priority} to its ceiling {ceiling}, or 0 for the ceiling"
            ),
            TableError::Levels {
                record,
                priority,
                ceiling,
            } => write!(
                f,
                "{record} has priority {priority} and ceiling {ceiling}: 1 <= priority <= ceiling <= {MAX_CEILING}"
            ),
            TableError::Watchdog { record, watch } => write!(
                f,
                "{record} has a watchdog of {} ns for heartbeats every {} ns: at least three periods, of more than 0",
                watch.deadline_ns, watch.period_ns
            ),
            TableError::ClientObjects { record } => {
                write!(f, "{record} is a client with a window or a binding")
            }
            TableError::Objects { record, count } => write!(
                f,
                "{record} has {count} windows and bindings, at most {START_NAMES}"
            ),
            TableError::PinHolders { record, count } => write!(
                f,
                "{record} has {count} pin holders, at most {PIN_HOLDERS_MAX}"
            ),
            TableError::StartNames { record, count } => write!(
                f,
                "{record} has {count} names in its start data, at most {START_DATA_MAX}"
            ),
            TableError::ObjectName { record, name } => write!(
                f,
                "{record} has a window or a binding named {name:?}: 1 to 16 bytes, none zero, each once"
            ),
            TableError::Window { record, name } => {
                write!(f, "{record} has the window {name} off whole pages")
            }
            TableError::Line { record, line } => write!(
                f,
                "{record} binds line {line}, which is no shared line ({}-{})",
                SHARED_LINES.start(),
                SHARED_LINES.end()
            ),
            TableError::Args { record, len } => write!(
                f,
                "{record} has {len} bytes of its own arguments, at most {OWN_ARGS_MAX}"
            ),
            TableError::HandleLimit { record, limit } => write!(
                f,
                "{record} has room for {limit} handles: 1 to {HANDLE_LIMIT_MAX}"
            ),
            TableError::Quota { record, quota } => write!(
                f,
                "{record} has a quota of {quota} bytes: whole pages, at least {MIN_QUOTA}"
            ),
            TableError::Dma { record, name } => write!(
                f,
                "{record} has the DMA object {name}: a trusted service's, of a power of two of pages up to {}",
                abi::MAX_CONTIGUOUS_PAGES
            ),
            TableError::Quiesce { record, window } => write!(
                f,
                "{record} has a stopping write through {window}: a window of its own, 8 or 32 bits aligned within it"
            ),
            TableError::Root { record } => write!(
                f,
                "{record} has root: one POSIX process at most, which connects to {PROCESS_SERVICE}"
            ),
            TableError::Shares { threads, timers } => write!(
                f,
                "the shares add up to {threads} thread numbers and {timers} timer places: at most {} and {}, one of either with the other",
                SYSTEM_THREADS - INIT_KEEP_THREADS,
                SYSTEM_TIMERS - INIT_KEEP_TIMERS
            ),
            TableError::Cpus { record } => write!(
                f,
                "{record} has no CPU, or a POSIX process has a CPU the process service lacks"
            ),
            TableError::Layers { record } => write!(
                f,
                "{record} is a layer client: there is one at most, it is a native program, and it connects to {RAM_SERVICE}"
            ),
            TableError::Waits { record, service } => write!(
                f,
                "{record} waits for {service}: a wait names another record that is a service with no waits of its own, a deadline of 1 to {WAIT_MAX_MS} ms, and a record has {WAITS_MAX} waits at most, each service once"
            ),
            TableError::Budget { record, name } => write!(
                f,
                "{record} has the budget {name:?} off the rules: a name of 1 to 16 bytes that is its own, a C of at least {} ns and at most T, a T of at least {} ns and at most {} ns, `low` from 1 to the record's priority, a CPU of 0 to 7",
                abi::MIN_BUDGET_NS,
                abi::MIN_PERIOD_NS,
                abi::MAX_PERIOD_NS
            ),
            TableError::BudgetShare { cpu, ppm } => write!(
                f,
                "the budgets on CPU {cpu} take {ppm} parts per million of it (CPU 0 with its reserve of {CPU0_RESERVE_PPM}, CPU 1 with {CPU1_RESERVE_PPM}), at most {BUDGET_SHARE_MAX_PPM}"
            ),
            TableError::LowBudgetShare { cpu, ppm } => write!(
                f,
                "the budgets of the records at levels 2 to 32 on CPU {cpu} take {ppm} parts per million of it, at most {LOW_BUDGET_SHARE_MAX_PPM}"
            ),
            TableError::Band { record, rule } => write!(
                f,
                "{record} has a ceiling in the band of the real-time programs ({} to {}) and {}",
                levels::BAND_LOW,
                levels::BAND_TOP,
                rule.words()
            ),
            TableError::Free { record } => write!(
                f,
                "{record} has a `free` above its ceiling, or one that is set with budgets and not below its priority"
            ),
            TableError::Power { record } => write!(
                f,
                "{record} may stop the system: it is a service of its own that does not connect to {PROCESS_SERVICE}"
            ),
        }
    }
}

/// Checks `table` (spec 13.4) and gives the order to start its records
/// in. The checks, in this order: at most MAX_RECORDS records; names of 1
/// to 16 bytes, none zero, none twice; each connection names a service of
/// the table; no cycle of connections, a record that connects to itself
/// among them; the base priority of each service not below the ceiling of
/// any record that connects to it; 1 <= priority <= ceiling <=
/// MAX_CEILING; the watchdog of a service at least three periods of more
/// than 0, and no window or binding for a client; at most START_NAMES
/// windows and bindings, all named once, windows of whole pages and lines
/// in SHARED_LINES; at most OWN_ARGS_MAX bytes of its own arguments, the
/// addresses of its DMA objects among them, room for 1 to
/// HANDLE_LIMIT_MAX handles and a quota of whole pages, at least
/// MIN_QUOTA; DMA objects only for a trusted service, each named and of a
/// power of two of pages up to abi::MAX_CONTIGUOUS_PAGES; each write that
/// stops the device on a word within a window of the record; root for one
/// POSIX process at most. Whether the program is in the boot image, init
/// checks at its start.
pub fn check(table: &[Record]) -> Result<Order, TableError<'_>> {
    #[cfg(feature = "timeline")]
    if table
        .iter()
        .filter(|r| r.timeline == Some(TimelineRole::Reader))
        .nth(1)
        .is_some()
    {
        return Err(TableError::MultipleReaders);
    }
    if table.len() > MAX_RECORDS {
        return Err(TableError::TooMany { count: table.len() });
    }
    for (place, r) in table.iter().enumerate() {
        if Name::new(r.name.as_bytes()).is_err() {
            return Err(TableError::Name { place });
        }
        if find(table, r.name.as_bytes()) != Some(place) {
            return Err(TableError::Repeated { name: r.name });
        }
    }
    for r in table {
        for &to in r.connects {
            match find(table, to.as_bytes()) {
                None => return Err(TableError::Unknown { record: r.name, to }),
                Some(s) if table[s].is_client() => {
                    return Err(TableError::ToClient { record: r.name, to });
                }
                Some(_) => {}
            }
        }
    }
    if let Some(cycle) = cycle(table) {
        return Err(TableError::Cycle(cycle));
    }
    for client in table {
        for s in connections(table, client) {
            let service = &table[s];
            if !loader_grant(client.name, service.name.as_bytes())
                && service.priority < client.calls_level()
            {
                return Err(TableError::BelowClient {
                    service: service.name,
                    priority: service.priority,
                    client: client.name,
                    ceiling: client.calls_level(),
                });
            }
        }
    }
    for r in table {
        check_record(r)?;
    }
    for (place, r) in table.iter().enumerate() {
        let first = table.iter().position(|r| r.root) == Some(place);
        if r.root && (!r.is_posix() || !first) {
            return Err(TableError::Root { record: r.name });
        }
    }
    check_shares(table)?;
    check_cpus(table)?;
    check_layers(table)?;
    check_waits(table)?;
    check_budgets(table)?;
    check_free(table)?;
    check_band(table)?;
    check_power(table)?;
    Ok(order(table))
}

/// The explicit shares of `table` (spec 13.4): each of both kinds or of
/// neither, and their sums at most what init has left of the system's after
/// it keeps INIT_KEEP_THREADS and INIT_KEEP_TIMERS for itself.
fn check_shares(table: &[Record]) -> Result<(), TableError<'static>> {
    let (mut threads, mut timers) = (0u64, 0u64);
    for r in table {
        threads += u64::from(r.shares.threads);
        timers += u64::from(r.shares.timers);
        if (r.shares.threads == 0) != (r.shares.timers == 0) {
            return Err(TableError::Shares { threads, timers });
        }
    }
    if threads > u64::from(SYSTEM_THREADS - INIT_KEEP_THREADS)
        || timers > u64::from(SYSTEM_TIMERS - INIT_KEEP_TIMERS)
    {
        return Err(TableError::Shares { threads, timers });
    }
    Ok(())
}

/// The layer clients of `table`: the layer session is one client's, which is not a POSIX
/// process and connects to the RAM service.
fn check_layers(table: &[Record]) -> Result<(), TableError<'static>> {
    let mut seen = false;
    for r in table.iter().filter(|r| LAYER_CLIENTS.contains(&r.name)) {
        if seen || r.is_posix() || !r.connects.contains(&RAM_SERVICE) {
            return Err(TableError::Layers { record: r.name });
        }
        seen = true;
    }
    Ok(())
}

/// The time budgets of `table` (spec 8): each within the rules of the call
/// that makes it, its name its own among the record's objects, and the shares
/// of the budgets on a CPU within the two caps (`BUDGET_SHARE_MAX_PPM` for the
/// records above level 32, `LOW_BUDGET_SHARE_MAX_PPM` for those at 2 to 32), so
/// that the levels below the budgets keep the rest.
fn check_budgets(table: &[Record]) -> Result<(), TableError<'static>> {
    let mut ppm = [0u64; kboot::bootinfo::MAX_CPUS];
    let mut low_ppm = [0u64; kboot::bootinfo::MAX_CPUS];
    for r in table {
        for (i, b) in r.budgets.iter().enumerate() {
            let own = Name::new(b.name.as_bytes()).is_ok()
                && !START_DATA_NAMES.contains(&b.name)
                && !r.budgets[..i].iter().any(|o| o.name == b.name)
                && !r.windows.iter().any(|w| w.name == b.name)
                && !r.bindings.iter().any(|o| o.name == b.name)
                && !r.dma.iter().any(|d| d.name == b.name);
            let fine = own
                && b.c_ns >= abi::MIN_BUDGET_NS
                && b.c_ns <= b.t_ns
                && b.t_ns >= abi::MIN_PERIOD_NS
                && b.t_ns <= abi::MAX_PERIOD_NS
                && (1..=r.priority).contains(&b.low)
                // Only a record at level 1 may have a budget that never demotes it.
                && (b.low < r.priority || r.priority == 1)
                && usize::from(b.cpu) < ppm.len();
            if !fine {
                return Err(TableError::Budget {
                    record: r.name,
                    name: b.name,
                });
            }
            if b.takes_share(r.priority) {
                let sums = if r.priority > levels::SERVICE_LOW {
                    &mut ppm
                } else {
                    &mut low_ppm
                };
                sums[usize::from(b.cpu)] += b.share_ppm();
            }
        }
    }
    for (cpu, &sum) in ppm.iter().enumerate() {
        let sum = match cpu {
            0 => sum + CPU0_RESERVE_PPM,
            1 => sum + CPU1_RESERVE_PPM,
            _ => sum,
        };
        // The break: a table whose budgets take all of a CPU passes.
        if cfg!(not(feature = "break-budget-share")) && sum > BUDGET_SHARE_MAX_PPM {
            return Err(TableError::BudgetShare {
                cpu: cpu as u8,
                ppm: sum,
            });
        }
    }
    for (cpu, &sum) in low_ppm.iter().enumerate() {
        // The break: the levels at 2 to 32 have no cap of their own.
        if cfg!(not(any(
            feature = "break-budget-share",
            feature = "break-low-budget-share"
        ))) && sum > LOW_BUDGET_SHARE_MAX_PPM
        {
            return Err(TableError::LowBudgetShare {
                cpu: cpu as u8,
                ppm: sum,
            });
        }
    }
    Ok(())
}

/// The `free` init passes to `process_create` for an instance of `record` (x2, bits 8-15).
pub fn free_of(record: &Record) -> u8 {
    // The break: init passes none, so the threads of the services without a budget work at
    // their own levels.
    if cfg!(feature = "break-record-free") {
        0
    } else {
        record.free
    }
}

/// The `free` level of each record of `table` (spec 8): at most its ceiling, and when set, only
/// for a record with budgets, below its priority. A record without budgets never binds, so the
/// level would hold its threads down for good.
fn check_free(table: &[Record]) -> Result<(), TableError<'static>> {
    for r in table {
        let fine =
            r.free <= r.ceiling && (r.free == 0 || (!r.budgets.is_empty() && r.free < r.priority));
        if !fine {
            return Err(TableError::Free { record: r.name });
        }
    }
    Ok(())
}

/// Whether threads of `r` may run in the band of the real-time programs.
pub fn in_band(r: &Record) -> bool {
    r.ceiling >= levels::BAND_LOW
}

/// Whether `r` may start with the CPUs of the mask `up`: a record in the band needs the CPU of each
/// of its budgets, since on another CPU it would run with none.
pub fn band_starts(r: &Record, up: u64) -> bool {
    !in_band(r) || r.budgets.iter().all(|b| r.cpus & up & 1 << b.cpu != 0)
}

/// The records of the wake-up latency measurement, in the images made for it alone: their load
/// runs on every CPU, and they may stand beside the switch.
const BAND_MEASUREMENT: &[&str] = if cfg!(any(feature = "wake-latency", feature = "pi5-wake")) {
    &["pc-capture", "pc-probe"]
} else {
    &[]
};

/// The rules of the records in the band (`BandRule`).
fn check_band(table: &[Record]) -> Result<(), TableError<'static>> {
    check_band_but(table, BAND_MEASUREMENT)
}

/// `check_band` with the records of `measured` free of the rules `Cpu` and `Switch`.
fn check_band_but(table: &[Record], measured: &[&str]) -> Result<(), TableError<'static>> {
    let switch = levels::NETD_SWITCH.budget().cpu;
    let switched = find(table, NET_SERVICE.as_bytes()).is_some();
    let among_programs = |level: u8| (1..=levels::POSIX_CEILING).contains(&level);
    for r in table {
        let refused = |rule| {
            Err(TableError::Band {
                record: r.name,
                rule,
            })
        };
        if !in_band(r) {
            if r.band_calls.is_some() {
                return refused(BandRule::Service);
            }
            continue;
        }
        let free_of_cpus = measured.contains(&r.name);
        let low = if r.is_client() {
            levels::BAND_PROGRAM_LOW
        } else {
            levels::SERVICE_LOW
        };
        let unbudgeted = cfg!(feature = "break-band-no-budget");
        let mut budgets = r.budgets.iter();
        let serves = |s: &Record| {
            in_band(s) && !s.is_client() && s.priority >= r.ceiling && s.cpus == r.cpus
        };
        if r.is_posix() {
            return refused(BandRule::Posix);
        }
        if r.priority < levels::BAND_LOW {
            return refused(BandRule::Base);
        }
        if r.budgets.is_empty() && !unbudgeted {
            return refused(BandRule::Budget);
        }
        if !among_programs(r.free) && !unbudgeted {
            return refused(BandRule::Free);
        }
        if r.budgets.iter().any(|b| b.low > low) {
            return refused(BandRule::Low);
        }
        if !among_programs(r.calls_at) {
            return refused(BandRule::CallsAt);
        }
        if !free_of_cpus && r.budgets.iter().any(|b| r.cpus != 1 << b.cpu) {
            return refused(BandRule::Cpu);
        }
        if r.band_calls.is_some_and(|name| {
            !r.is_client()
                || !r.connects.contains(&name)
                || find(table, name.as_bytes()).is_none_or(|s| !serves(&table[s]))
        }) {
            return refused(BandRule::Service);
        }
        if !free_of_cpus && switched && budgets.any(|b| b.cpu == switch) {
            return refused(BandRule::Switch);
        }
    }
    Ok(())
}

/// The records that may stop the system, those named POWER_SERVICE and PROCESS_SERVICE, are
/// services that do not connect to the process service.
fn check_power(table: &[Record]) -> Result<(), TableError<'static>> {
    let stops = |r: &&Record| [POWER_SERVICE, PROCESS_SERVICE].contains(&r.name);
    match table
        .iter()
        .filter(stops)
        .find(|r| r.is_client() || r.is_posix())
    {
        Some(r) => Err(TableError::Power { record: r.name }),
        None => Ok(()),
    }
}

/// The waits of `table` (spec 5, section 4): each names another record that
/// is a service and waits for none (so no chain and no cycle of waits), once,
/// with a deadline of 1 to WAIT_MAX_MS ms; WAITS_MAX at most.
fn check_waits(table: &[Record]) -> Result<(), TableError<'static>> {
    for r in table {
        for (i, wait) in r.waits.iter().enumerate() {
            let fine = i < WAITS_MAX
                && (1..=WAIT_MAX_MS).contains(&wait.deadline_ms)
                && wait.service != r.name
                && !r.waits[..i].iter().any(|w| w.service == wait.service)
                && find(table, wait.service.as_bytes())
                    .is_some_and(|s| !table[s].is_client() && table[s].waits.is_empty());
            if !fine {
                return Err(TableError::Waits {
                    record: r.name,
                    service: wait.service,
                });
            }
        }
    }
    Ok(())
}

/// The CPU masks of `table` (spec 13.4): none empty, and those of the POSIX
/// processes within the mask of the process service they connect to.
fn check_cpus(table: &[Record]) -> Result<(), TableError<'static>> {
    for r in table {
        if r.cpus == 0 {
            return Err(TableError::Cpus { record: r.name });
        }
        if r.is_posix()
            && let Some(service) = find(table, PROCESS_SERVICE.as_bytes())
            && r.cpus & !table[service].cpus != 0
        {
            return Err(TableError::Cpus { record: r.name });
        }
    }
    Ok(())
}

/// The names init gives an instance of `r` in its start data besides
/// `process` and `thread` (worker.rs, `start_data`; serve.rs,
/// `posix_instance`): the resources of `console`, `log` and `trace`, the
/// boot image of the services that read it, the DMA objects, the time
/// budgets, and for a POSIX process its sessions with the process service (the identity
/// session counted whether or not the instance gets one).
pub fn start_data_names(r: &Record) -> usize {
    let resources = usize::from(r.console) + usize::from(r.log) + usize::from(r.trace);
    let image = [PROCESS_SERVICE, RAM_SERVICE, CLOCK_SERVICE].contains(&r.name);
    let posix = if r.is_posix() { 2 } else { 0 };
    resources
        + usize::from(image)
        + usize::from(r.name == ENTROPY_SERVICE)
        + usize::from(r.name == net::WGD.name)
        + r.windows.iter().filter(|w| is_start_window(w)).count()
        + usize::from(gives_msi(r))
        + usize::from(r.pin_holders)
        + r.dma.len()
        + r.budgets.len()
        + posix
        + 2 * usize::from(timeline_objects(r))
        + usize::from(gives_relay(r))
}

/// Whether init gives `r` an end of the hand-off of span batches (`proto_init::relay`): the
/// records `cwrelay` and `traced` (or `relay-probe`, its stand-in in the guest test of
/// `cwrelay`) of a table that has `cwrelay` and one of the others.
pub fn gives_relay(r: &Record) -> bool {
    let has = |name| table().iter().any(|t| t.name == name);
    matches!(r.name, "traced" | "relay-probe" | "cwrelay")
        && has("cwrelay")
        && (has("traced") || has("relay-probe"))
}

/// Keep timeline rights separate from the log and scheduling policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimelineRole {
    Reader,
    Writer,
}

fn timeline_objects(_r: &Record) -> bool {
    #[cfg(feature = "timeline")]
    {
        _r.timeline.is_some()
    }
    #[cfg(not(feature = "timeline"))]
    {
        false
    }
}

/// The label init binds line `i` of `r` through (serve.rs, `objects`):
/// `proto_init::binding_label(i)` for a record with more than one binding,
/// so that the service tells its lines apart; none for a record with one,
/// whose interrupts come through the registered channel itself.
pub fn binding_label(r: &Record, i: usize) -> Option<u64> {
    (r.bindings.len() > 1 && i < r.bindings.len()).then(|| proto_init::binding_label(i))
}

/// The services that may bring a second channel in REGISTER: a thread of
/// their own waits on it for the interrupts of the first line (netd's switch
/// thread, a level above the loop). The record's ceiling is above its
/// priority, and init binds that line through the channel at the ceiling.
pub const LINE_THREAD: &[&str] = &[NET_SERVICE];

/// Whether `r` declares a thread of its own for its first line.
pub fn line_thread(r: &Record) -> bool {
    LINE_THREAD.contains(&r.name) && r.ceiling > r.priority && !r.bindings.is_empty()
}

/// Where init binds line `i` of `r` (serve.rs, `objects`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Through {
    /// The second channel the service brought, at the record's ceiling.
    Bound,
    /// A session of the second channel with this label, at the ceiling.
    BoundLabelled(u64),
    /// A session of the registered channel with this label.
    Labelled(u64),
    /// The registered channel itself.
    Plain,
}

/// The route of line `i` of `r` when the service brought `bound` (a second
/// channel): the first line of a record that declares a thread for it goes
/// through that channel, the others as `binding_label` says.
pub fn binding_route(r: &Record, i: usize, bound: bool) -> Through {
    // Every event of an MSI device goes to that thread, each with the label
    // of its binding, so that the thread tells its vectors apart.
    if bound && line_thread(r) && r.bindings.get(i).is_some_and(|b| b.event().is_some()) {
        return Through::BoundLabelled(proto_init::binding_label(i));
    }
    if bound && i == 0 && line_thread(r) {
        return Through::Bound;
    }
    match binding_label(r, i) {
        Some(label) => Through::Labelled(label),
        None => Through::Plain,
    }
}

/// The checks of one record by itself, from its levels on (`check`).
pub(crate) fn check_record(r: &Record) -> Result<(), TableError<'static>> {
    let record = r.name;
    if r.priority == 0 || r.priority > r.ceiling || r.ceiling > MAX_CEILING {
        return Err(TableError::Levels {
            record,
            priority: r.priority,
            ceiling: r.ceiling,
        });
    }
    // The threads of a record in the band go down among the programs for their calls (`check_band`).
    let least = if in_band(r) { 1 } else { r.priority };
    if r.calls_at != 0 && !(least..=r.ceiling).contains(&r.calls_at) {
        return Err(TableError::CallsAt {
            record,
            calls_at: r.calls_at,
            priority: r.priority,
            ceiling: r.ceiling,
        });
    }
    match r.kind {
        Kind::Service(watch) => {
            if watch.period_ns == 0 || watch.deadline_ns / 3 < watch.period_ns {
                return Err(TableError::Watchdog { record, watch });
            }
        }
        Kind::Client => {
            if !r.windows.is_empty() || !r.bindings.is_empty() {
                return Err(TableError::ClientObjects { record });
            }
        }
    }
    let count = r.windows.iter().filter(|w| is_in_reply(w)).count() + r.bindings.len();
    if count > START_NAMES {
        return Err(TableError::Objects { record, count });
    }
    if usize::from(r.pin_holders) > PIN_HOLDERS_MAX {
        return Err(TableError::PinHolders {
            record,
            count: r.pin_holders,
        });
    }
    let count = start_data_names(r);
    if count > START_DATA_MAX {
        return Err(TableError::StartNames { record, count });
    }
    // The names of the reply to REGISTER and those of the start data
    // init gives (START_DATA_NAMES and the DMA objects): each once, so no
    // handle is given under a name another took.
    let windows = r.windows.iter().map(|w| w.name);
    let names = windows
        .clone()
        .chain(r.bindings.iter().map(|b| b.name))
        .chain(r.dma.iter().map(|d| d.name));
    for (i, name) in names.clone().enumerate() {
        let once = names.clone().position(|n| n == name) == Some(i);
        if Name::new(name.as_bytes()).is_err() || !once || START_DATA_NAMES.contains(&name) {
            return Err(TableError::ObjectName { record, name });
        }
    }
    for w in r.windows {
        // A write-combined window is over a BAR (resolved: a fixed window, which `resolve` made
        // from a prefetchable BAR alone) or over the frame buffer, and it travels to no one
        // else.
        let combined_ok = !w.write_combine
            || (!w.duplicate
                && matches!(
                    w.at,
                    At::Bar { .. } | At::BarWhole { .. } | At::Fixed | At::Framebuffer
                ));
        // The frame buffer's place is the device tree's: the table names none.
        let placed = if w.at == At::Framebuffer {
            w.base == 0 && w.len == 0 && w.write_combine
        } else {
            w.len != 0 && w.base.is_multiple_of(PAGE) && w.len.is_multiple_of(PAGE)
        };
        if !placed || !combined_ok {
            return Err(TableError::Window {
                record,
                name: w.name,
            });
        }
    }
    for b in r.bindings {
        if !SHARED_LINES.contains(&b.line) && b.event().is_none() {
            return Err(TableError::Line {
                record,
                line: b.line,
            });
        }
    }
    // The process service has the line of the roots before its own arguments (`roots_mask`).
    let roots_line = if r.name == PROCESS_SERVICE {
        proto_init::ROOTS_LINE_MAX
    } else {
        0
    };
    let address = r.mac_alias.map_or(0, |_| crate::ethernet::ADDRESS_LEN);
    let die = usize::from(r.name == RADIO_SERVICE);
    let key = if r.ssh_key {
        crate::ssh_key::LINE_LEN + 1
    } else {
        0
    };
    let buffer = if r.windows.iter().any(|w| w.at == At::Framebuffer) {
        textscreen::handoff::HANDOFF_LEN
    } else {
        0
    };
    let own = r.args.len() + 8 * r.dma.len() + roots_line + address + die + key + buffer;
    if own > OWN_ARGS_MAX {
        return Err(TableError::Args { record, len: own });
    }
    if !(1..=HANDLE_LIMIT_MAX).contains(&r.handle_limit) {
        return Err(TableError::HandleLimit {
            record,
            limit: r.handle_limit,
        });
    }
    if r.quota < MIN_QUOTA || !r.quota.is_multiple_of(PAGE) {
        return Err(TableError::Quota {
            record,
            quota: r.quota,
        });
    }
    for d in r.dma {
        let pages = d.size / PAGE;
        let fits = d.size.is_multiple_of(PAGE)
            && pages.is_power_of_two()
            && pages <= abi::MAX_CONTIGUOUS_PAGES;
        let named = Name::new(d.name.as_bytes()).is_ok() && r.dma.len() <= MAX_DMA;
        if !r.trusted || r.is_client() || !fits || !named {
            return Err(TableError::Dma {
                record,
                name: d.name,
            });
        }
    }
    for q in r.quiesce.iter().chain(r.start).chain(r.release) {
        let window = r.windows.iter().find(|w| w.name == q.window);
        let bytes = u64::from(q.bits / 8);
        let width = matches!(q.bits, 8 | 32) && (q.bits == 32 || q.value <= 0xFF);
        let gate = q.only_if.is_none_or(|g| {
            r.windows.iter().any(|w| {
                w.name == g.window
                    && !w.write_combine
                    && g.offset.is_multiple_of(4)
                    && g.offset + 4 <= w.len
                    && g.stands
                        .iter()
                        .all(|s| s.offset.is_multiple_of(4) && s.offset / PAGE == g.offset / PAGE)
            })
        });
        let confirm = q.confirm.is_none_or(|c| {
            r.windows.iter().any(|w| {
                w.name == c.window
                    && !w.write_combine
                    && c.offset.is_multiple_of(4)
                    && c.offset + 4 <= w.len
            })
        });
        let within = width
            && gate
            && confirm
            // A write-combined window is written only by the service that holds it: init's
            // writes to a device go through windows of the ordinary kind.
            && window.is_some_and(|w| {
                !w.write_combine
                    && w.at != At::Kept
                    && q.offset.is_multiple_of(bytes)
                    && q.offset + bytes <= w.len
            });
        if !within {
            return Err(TableError::Quiesce {
                record,
                window: q.window,
            });
        }
    }
    Ok(())
}

/// The places of the records `r` connects to, those of the table.
fn connections<'a>(table: &'a [Record], r: &'a Record) -> impl Iterator<Item = usize> + 'a {
    r.connects
        .iter()
        .filter_map(|to| find(table, to.as_bytes()))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mark {
    New,
    Open,
    Done,
}

/// The first cycle of connections a search in depth finds, from the
/// records in the order of the table.
fn cycle(table: &[Record]) -> Option<Cycle<'_>> {
    let mut marks = [Mark::New; MAX_RECORDS];
    let mut path = [0; MAX_RECORDS];
    for start in 0..table.len() {
        if marks[start] == Mark::New
            && let Some(cycle) = visit(table, start, &mut marks, &mut path, 0)
        {
            return Some(cycle);
        }
    }
    None
}

/// Visits record `at` at depth `depth` of the search, `path[..depth]`
/// the records on the way to it.
fn visit<'a>(
    table: &'a [Record],
    at: usize,
    marks: &mut [Mark; MAX_RECORDS],
    path: &mut [u8; MAX_RECORDS],
    depth: usize,
) -> Option<Cycle<'a>> {
    marks[at] = Mark::Open;
    // A table has at most MAX_RECORDS records (`check`).
    path[depth] = at as u8;
    for next in connections(table, &table[at]) {
        match marks[next] {
            Mark::Open => {
                let from = path[..=depth]
                    .iter()
                    .position(|&p| usize::from(p) == next)?;
                let mut cycle = Cycle {
                    table,
                    places: [0; MAX_RECORDS + 1],
                    len: depth + 2 - from,
                };
                cycle.places[..depth + 1 - from].copy_from_slice(&path[from..=depth]);
                cycle.places[depth + 1 - from] = next as u8;
                return Some(cycle);
            }
            Mark::New => {
                if let Some(cycle) = visit(table, next, marks, path, depth + 1) {
                    return Some(cycle);
                }
            }
            Mark::Done => {}
        }
    }
    marks[at] = Mark::Done;
    None
}

/// The order of a table with no cycle: each time, of the records whose
/// connections all started, the one with the highest ceiling, then the
/// first in the table.
fn order(table: &[Record]) -> Order {
    let mut order = Order {
        places: [0; MAX_RECORDS],
        len: 0,
    };
    let mut started = [false; MAX_RECORDS];
    while order.len < table.len() {
        let ready = (0..table.len())
            .filter(|&p| !started[p])
            .filter(|&p| connections(table, &table[p]).all(|s| started[s]));
        // The highest ceiling, the first place of equals: max_by_key
        // gives the last of equals, so the places go by in reverse.
        let Some(next) = ready.rev().max_by_key(|&p| table[p].ceiling) else {
            break;
        };
        started[next] = true;
        order.places[order.len] = next;
        order.len += 1;
    }
    order
}

pub mod aws;
pub mod base;
pub mod bench;
pub mod ceiling;
pub mod comp;
pub mod console_flood;
pub mod console_lines;
pub mod cycle;
pub mod desk;
pub mod doom;
pub mod entropy;
mod fb_qemu;
pub mod focus;
pub mod frame;
pub mod fstack;
pub mod gles;
pub mod gpu;
pub mod input;
#[cfg(any(feature = "table-budget-journal", feature = "budgets-burner", test))]
pub mod journal;
pub mod late;
#[cfg(any(feature = "table-posix-lock-ring", test))]
pub mod lock_ring;
pub mod lvgl;
pub mod mac;
pub mod net;
pub mod never;
pub mod normal;
pub mod pc_probe;
pub mod pi5;
pub mod ping_flood;
pub mod pkg;
pub mod ramfs;
pub mod screen;
pub mod shutdown;
pub mod test;
pub mod usb;
pub mod vz;
pub mod watch_slow;
pub mod wayland;
pub mod wfc;
pub mod wfd;
pub mod window;

/// The table features of the build: one at most.
const TABLE_FEATURES: usize = cfg!(feature = "table-test") as usize
    + cfg!(feature = "table-never-policy") as usize
    + cfg!(feature = "table-late-connect") as usize
    + cfg!(feature = "table-watch-slow") as usize
    + cfg!(feature = "table-ping-flood") as usize
    + cfg!(feature = "table-cycle") as usize
    + cfg!(feature = "table-mac") as usize
    + cfg!(feature = "table-ceiling") as usize
    + cfg!(feature = "table-budget-journal") as usize
    + cfg!(feature = "vz") as usize
    + cfg!(feature = "table-ramfs") as usize
    + cfg!(feature = "table-layer-probe") as usize
    + cfg!(feature = "table-busybox") as usize
    + cfg!(feature = "table-busybox-dialog") as usize
    + cfg!(feature = "table-busybox-dialog-data") as usize
    + cfg!(feature = "table-doom") as usize
    + cfg!(feature = "table-doom-free") as usize
    + cfg!(feature = "table-lvgl") as usize
    + cfg!(feature = "table-frame") as usize
    + cfg!(feature = "table-base") as usize
    + cfg!(feature = "table-posix-dialog") as usize
    + cfg!(feature = "table-posix-dialog-vz") as usize
    + cfg!(feature = "table-posix-abi") as usize
    + cfg!(feature = "table-relibc") as usize
    + cfg!(feature = "table-relibc-threads") as usize
    + cfg!(feature = "table-cxx-probe") as usize
    + cfg!(feature = "table-gles-pbuffer") as usize
    + cfg!(feature = "table-deqp") as usize
    + cfg!(feature = "table-gles-window") as usize
    + cfg!(feature = "table-gles") as usize
    + cfg!(feature = "table-gles-steps") as usize
    + cfg!(feature = "table-posix-procs") as usize
    + cfg!(feature = "table-posix-lock-ring") as usize
    + cfg!(feature = "table-posix-shares") as usize
    + cfg!(feature = "table-posix-native-vz") as usize
    + cfg!(feature = "table-posix-files") as usize
    + cfg!(feature = "table-loader-channels") as usize
    + cfg!(feature = "table-posix-poll") as usize
    + cfg!(feature = "table-posix-fdx") as usize
    + cfg!(feature = "table-wl-pair") as usize
    + cfg!(feature = "table-wl-pair-file") as usize
    + cfg!(feature = "table-wl-stress") as usize
    + cfg!(feature = "table-posix-sock") as usize
    + cfg!(feature = "table-posix-ipc") as usize
    + cfg!(feature = "table-posix-pty") as usize
    + cfg!(feature = "table-posix-steps") as usize
    + cfg!(feature = "table-os-test") as usize
    + cfg!(feature = "table-os-test-data") as usize
    + cfg!(feature = "table-os-test-layer") as usize
    + cfg!(feature = "table-posix-abi-vz") as usize
    + cfg!(feature = "table-busybox-dialog-vz") as usize
    + cfg!(feature = "table-rtbench-vz") as usize
    + cfg!(feature = "table-rtbench-posix") as usize
    + cfg!(feature = "table-rtbench-posix-vz") as usize
    + cfg!(feature = "table-tty") as usize
    + cfg!(feature = "table-console-lines") as usize
    + cfg!(feature = "table-console-flood") as usize
    + cfg!(feature = "table-screen") as usize
    + cfg!(feature = "table-pc-probe") as usize
    + cfg!(feature = "table-tty-vz") as usize
    + cfg!(feature = "table-tty-steps") as usize
    + cfg!(feature = "table-service-budget") as usize
    + cfg!(feature = "table-service-budget-core") as usize
    + cfg!(feature = "table-posix-tty") as usize
    + cfg!(feature = "table-posix-tty-vz") as usize
    + cfg!(feature = "table-entropy") as usize
    + cfg!(feature = "table-entropy-vz") as usize
    + cfg!(feature = "table-entropy-seed") as usize
    + cfg!(feature = "table-gpu") as usize
    + cfg!(feature = "table-comp") as usize
    + cfg!(feature = "table-focus") as usize
    + cfg!(feature = "table-focus-wm") as usize
    + cfg!(feature = "table-focus-top") as usize
    + cfg!(feature = "table-net") as usize
    + cfg!(feature = "table-net-probe") as usize
    + cfg!(feature = "table-net-traced") as usize
    + cfg!(feature = "table-net-relay") as usize
    + cfg!(feature = "table-net-relay-data") as usize
    + cfg!(feature = "table-net-relay-traced") as usize
    + (cfg!(feature = "table-vpn") && !cfg!(feature = "table-aws")) as usize
    + cfg!(feature = "table-nginx-cache") as usize
    + cfg!(feature = "table-pci-walk-vz") as usize
    + cfg!(feature = "table-pci-walk-qemu") as usize
    + cfg!(feature = "table-blk-probe") as usize
    + cfg!(feature = "table-blk-probe-nvme") as usize
    + cfg!(feature = "table-data-probe") as usize
    + cfg!(feature = "table-datakey-probe") as usize
    + cfg!(feature = "table-store-probe") as usize
    + cfg!(feature = "table-init-wait") as usize
    + cfg!(feature = "table-pkg-slot") as usize
    + cfg!(feature = "table-net-vz") as usize
    + cfg!(feature = "table-net-vz2") as usize
    + cfg!(feature = "table-bench-vz") as usize
    + cfg!(feature = "table-bench-pinned-vz") as usize
    + cfg!(feature = "table-bench-cpu0-vz") as usize
    + cfg!(feature = "table-bench-fast-vz") as usize
    + cfg!(feature = "table-bench-fast-switch-vz") as usize
    + cfg!(feature = "table-bench-fast-switch-pinned-vz") as usize
    + cfg!(feature = "table-net-probe-two") as usize
    + cfg!(feature = "table-net-two") as usize
    + cfg!(feature = "table-input") as usize
    + cfg!(feature = "table-usb-input") as usize
    + cfg!(feature = "table-usb-compositor") as usize
    + cfg!(feature = "table-posix-random") as usize
    + cfg!(feature = "table-posix-random-restart") as usize
    + cfg!(feature = "table-posix-random-rejoin") as usize
    + cfg!(feature = "table-posix-random-limit") as usize
    + cfg!(feature = "table-posix-random-net") as usize
    + cfg!(feature = "table-posix-random-net2") as usize
    + cfg!(feature = "table-posix-display") as usize
    + cfg!(feature = "table-data-posix") as usize
    + cfg!(feature = "table-layer-names") as usize
    + cfg!(feature = "table-layer-posix") as usize
    + cfg!(feature = "table-layer-ash") as usize
    + cfg!(feature = "table-posix-window") as usize
    + cfg!(feature = "table-window-so") as usize
    + cfg!(feature = "table-window-poll") as usize
    + cfg!(feature = "table-desk") as usize
    + cfg!(feature = "table-desk-many") as usize
    + cfg!(feature = "table-desk-sixteen") as usize
    + cfg!(feature = "table-desk-manual") as usize
    + cfg!(feature = "table-wfc") as usize
    + cfg!(feature = "table-wfc-steps") as usize
    + cfg!(feature = "table-wfd") as usize
    + cfg!(feature = "table-wfd-steps") as usize
    + cfg!(feature = "table-display") as usize
    + cfg!(feature = "table-fstack-probe") as usize
    + cfg!(feature = "table-fstack-device") as usize
    + cfg!(feature = "table-fast-nginx") as usize
    + cfg!(feature = "table-fast-nginx-vz") as usize
    + cfg!(feature = "table-fast-scale") as usize
    + cfg!(feature = "table-fast-scale-vz") as usize
    + cfg!(feature = "table-fast-switch") as usize
    + cfg!(feature = "table-fast-switch-vz") as usize
    + cfg!(feature = "table-fast-switch-scale") as usize
    + cfg!(feature = "table-fast-switch-scale-vz") as usize
    + cfg!(feature = "table-posix-map-big") as usize
    + cfg!(feature = "table-shutdown") as usize
    + cfg!(feature = "table-stop-handlers") as usize
    + cfg!(feature = "table-stop-count") as usize
    + cfg!(feature = "table-timer-storm") as usize
    + cfg!(feature = "table-power-button") as usize
    + cfg!(feature = "table-aws-qemu") as usize
    + cfg!(feature = "table-pi5") as usize;
/// The kind of image this build is: the AWS image (or its stand on QEMU, `table-aws-qemu`), the image that ships (no table feature), or a
/// probe image (`watch::Image`).
pub const IMAGE: crate::watch::Image = if cfg!(feature = "table-aws")
    || cfg!(feature = "table-aws-qemu")
    || cfg!(feature = "table-never-policy")
{
    crate::watch::Image::Aws
} else if TABLE_FEATURES == 0 {
    crate::watch::Image::Release
} else {
    crate::watch::Image::Probe
};
// The short silence before a reset belongs to the probe of the policy alone.
const _: () = assert!(
    !cfg!(feature = "never-policy-probe") || cfg!(feature = "table-never-policy"),
    "never-policy-probe builds only with table-never-policy"
);
const _: () = assert!(
    matches!(TABLE_FEATURES, 0 | 1),
    "init builds with one table feature at a time"
);

/// The table init starts (spec 13.4): the one of the build's feature, or
/// the one that ships. The tables are constants, so a build carries only
/// the one it starts.
#[cfg(not(any(
    feature = "table-test",
    feature = "table-never-policy",
    feature = "table-late-connect",
    feature = "table-watch-slow",
    feature = "table-ping-flood",
    feature = "table-cycle",
    feature = "table-ceiling",
    feature = "table-budget-journal",
    feature = "vz",
    feature = "table-ramfs",
    feature = "table-layer-probe",
    feature = "table-busybox",
    feature = "table-busybox-dialog",
    feature = "table-busybox-dialog-data",
    feature = "table-doom",
    feature = "table-doom-free",
    feature = "table-lvgl",
    feature = "table-frame",
    feature = "table-base",
    feature = "table-posix-dialog",
    feature = "table-posix-dialog-vz",
    feature = "table-posix-abi",
    feature = "table-relibc",
    feature = "table-relibc-threads",
    feature = "table-cxx-probe",
    feature = "table-gles-pbuffer",
    feature = "table-deqp",
    feature = "table-gles-window",
    feature = "table-gles",
    feature = "table-gles-steps",
    feature = "table-posix-procs",
    feature = "table-posix-lock-ring",
    feature = "table-posix-shares",
    feature = "table-posix-native-vz",
    feature = "table-posix-files",
    feature = "table-loader-channels",
    feature = "table-posix-poll",
    feature = "table-posix-fdx",
    feature = "table-wl-pair",
    feature = "table-wl-pair-file",
    feature = "table-wl-stress",
    feature = "table-posix-sock",
    feature = "table-posix-ipc",
    feature = "table-posix-pty",
    feature = "table-posix-steps",
    feature = "table-os-test",
    feature = "table-os-test-data",
    feature = "table-os-test-layer",
    feature = "table-posix-abi-vz",
    feature = "table-busybox-dialog-vz",
    feature = "table-rtbench-vz",
    feature = "table-rtbench-posix",
    feature = "table-rtbench-posix-vz",
    feature = "table-tty",
    feature = "table-console-lines",
    feature = "table-console-flood",
    feature = "table-screen",
    feature = "table-pc-probe",
    feature = "table-tty-vz",
    feature = "table-tty-steps",
    feature = "table-service-budget",
    feature = "table-service-budget-core",
    feature = "table-posix-tty",
    feature = "table-posix-tty-vz",
    feature = "table-entropy",
    feature = "table-entropy-vz",
    feature = "table-entropy-seed",
    feature = "table-gpu",
    feature = "table-comp",
    feature = "table-focus",
    feature = "table-focus-wm",
    feature = "table-focus-top",
    feature = "table-net",
    feature = "table-net-probe",
    feature = "table-net-traced",
    feature = "table-net-relay",
    feature = "table-net-relay-data",
    feature = "table-net-relay-traced",
    feature = "table-vpn",
    feature = "table-nginx-cache",
    feature = "table-pci-walk-vz",
    feature = "table-pci-walk-qemu",
    feature = "table-blk-probe",
    feature = "table-blk-probe-nvme",
    feature = "table-data-probe",
    feature = "table-datakey-probe",
    feature = "table-store-probe",
    feature = "table-init-wait",
    feature = "table-pkg-slot",
    feature = "table-net-vz",
    feature = "table-net-vz2",
    feature = "table-bench-vz",
    feature = "table-bench-pinned-vz",
    feature = "table-bench-cpu0-vz",
    feature = "table-bench-fast-vz",
    feature = "table-bench-fast-switch-vz",
    feature = "table-bench-fast-switch-pinned-vz",
    feature = "table-net-probe-two",
    feature = "table-net-two",
    feature = "table-input",
    feature = "table-usb-input",
    feature = "table-usb-compositor",
    feature = "table-posix-random",
    feature = "table-posix-random-restart",
    feature = "table-posix-random-rejoin",
    feature = "table-posix-random-limit",
    feature = "table-posix-random-net",
    feature = "table-posix-random-net2",
    feature = "table-posix-display",
    feature = "table-data-posix",
    feature = "table-layer-names",
    feature = "table-layer-posix",
    feature = "table-layer-ash",
    feature = "table-posix-window",
    feature = "table-window-so",
    feature = "table-window-poll",
    feature = "table-desk",
    feature = "table-desk-many",
    feature = "table-desk-sixteen",
    feature = "table-desk-manual",
    feature = "table-wfc",
    feature = "table-wfc-steps",
    feature = "table-wfd",
    feature = "table-wfd-steps",
    feature = "table-display",
    feature = "table-fstack-probe",
    feature = "table-fstack-device",
    feature = "table-fast-nginx",
    feature = "table-fast-nginx-vz",
    feature = "table-fast-scale",
    feature = "table-fast-scale-vz",
    feature = "table-fast-switch",
    feature = "table-fast-switch-vz",
    feature = "table-fast-switch-scale",
    feature = "table-fast-switch-scale-vz",
    feature = "table-posix-map-big",
    feature = "table-aws",
    feature = "table-shutdown",
    feature = "table-stop-handlers",
    feature = "table-stop-count",
    feature = "table-timer-storm",
    feature = "table-power-button",
    feature = "table-mac",
    feature = "table-aws-qemu",
    feature = "table-pi5"
)))]
pub const TABLE: &[Record] = normal::TABLE;
#[cfg(feature = "table-ramfs")]
pub const TABLE: &[Record] = ramfs::TABLE;
#[cfg(feature = "table-layer-probe")]
pub const TABLE: &[Record] = ramfs::LAYER_PROBE_TABLE;
#[cfg(feature = "table-posix-files")]
pub const TABLE: &[Record] = ramfs::POSIX_FILES_TABLE;
#[cfg(feature = "table-posix-abi")]
pub const TABLE: &[Record] = ramfs::POSIX_ABI_TABLE;
#[cfg(feature = "table-relibc")]
pub const TABLE: &[Record] = ramfs::RELIBC_TABLE;
#[cfg(feature = "table-loader-channels")]
pub const TABLE: &[Record] = ramfs::LOADER_CHANNELS_TABLE;
#[cfg(feature = "table-posix-poll")]
pub const TABLE: &[Record] = ramfs::POSIX_POLL_TABLE;
#[cfg(feature = "table-posix-fdx")]
pub const TABLE: &[Record] = ramfs::POSIX_FDX_TABLE;
#[cfg(feature = "table-wl-pair")]
pub const TABLE: &[Record] = wayland::WL_PAIR_TABLE;
#[cfg(feature = "table-wl-pair-file")]
pub const TABLE: &[Record] = wayland::WL_PAIR_FILE_TABLE;
#[cfg(feature = "table-wl-stress")]
pub const TABLE: &[Record] = wayland::WL_STRESS_TABLE;
#[cfg(feature = "table-posix-sock")]
pub const TABLE: &[Record] = ramfs::POSIX_SOCK_TABLE;
#[cfg(feature = "table-posix-ipc")]
pub const TABLE: &[Record] = ramfs::POSIX_IPC_TABLE;
#[cfg(feature = "table-posix-pty")]
pub const TABLE: &[Record] = ramfs::POSIX_PTY_TABLE;
#[cfg(feature = "table-posix-lock-ring")]
pub const TABLE: &[Record] = lock_ring::TABLE;
#[cfg(feature = "table-posix-procs")]
pub const TABLE: &[Record] = ramfs::POSIX_PROCS_TABLE;
#[cfg(feature = "table-posix-shares")]
pub const TABLE: &[Record] = ramfs::POSIX_SHARES_TABLE;
#[cfg(feature = "table-posix-native-vz")]
pub const TABLE: &[Record] = vz::POSIX_NATIVE_TABLE;
#[cfg(feature = "table-posix-steps")]
pub const TABLE: &[Record] = ramfs::POSIX_STEPS_TABLE;
#[cfg(feature = "table-relibc-threads")]
pub const TABLE: &[Record] = ramfs::RELIBC_THREADS_TABLE;
#[cfg(feature = "table-cxx-probe")]
pub const TABLE: &[Record] = ramfs::CXX_PROBE_TABLE;
#[cfg(feature = "table-gles-pbuffer")]
pub const TABLE: &[Record] = gles::PBUFFER_TABLE;
#[cfg(feature = "table-gles-window")]
pub const TABLE: &[Record] = gles::WINDOW_TABLE;
#[cfg(feature = "table-deqp")]
pub const TABLE: &[Record] = gles::DEQP_TABLE;
#[cfg(feature = "table-gles")]
pub const TABLE: &[Record] = gles::TABLE;
#[cfg(feature = "table-gles-steps")]
pub const TABLE: &[Record] = gles::STEPS_TABLE;
#[cfg(feature = "table-os-test")]
pub const TABLE: &[Record] = ramfs::OS_TEST_TABLE;
#[cfg(feature = "table-os-test-data")]
pub const TABLE: &[Record] = ramfs::OS_TEST_DATA_TABLE;
#[cfg(feature = "table-os-test-layer")]
pub const TABLE: &[Record] = ramfs::OS_TEST_LAYER_TABLE;
#[cfg(feature = "table-busybox")]
pub const TABLE: &[Record] = ramfs::BUSYBOX_TABLE;
#[cfg(all(feature = "busybox-tests", not(feature = "busybox-tests-data")))]
pub const TABLE: &[Record] = &{
    let mut table = [ramfs::BUSYBOX_DIALOG_TABLE[0]; ramfs::BUSYBOX_DIALOG_TABLE.len()];
    table.copy_from_slice(ramfs::BUSYBOX_DIALOG_TABLE);
    // runtest, its sh -e child, a command substitution and a fourth pipeline stage.
    table[2].quota += 4 * ramfs::BUSYBOX_DIALOG_QUOTA;
    table
};
#[cfg(feature = "busybox-tests-data")]
pub const TABLE: &[Record] = &{
    const LEN: usize = ramfs::BUSYBOX_DIALOG_DATA_TABLE.len()
        + cfg!(feature = "busybox-tests-layer") as usize
        + cfg!(feature = "root-tests") as usize;
    let mut table = [ramfs::BUSYBOX_DIALOG_DATA_TABLE[0]; LEN];
    let mut i = 0;
    while i < ramfs::BUSYBOX_DIALOG_DATA_TABLE.len() {
        table[i] = ramfs::BUSYBOX_DIALOG_DATA_TABLE[i];
        i += 1;
    }
    table[2].quota += 4 * ramfs::BUSYBOX_DIALOG_QUOTA;
    #[cfg(feature = "root-tests")]
    {
        table[2] = net::NET_PROCESS_SERVICE;
        table[7] = Record {
            waits: table[7].waits,
            ..net::NET_LAUNCHER
        };
        table[LEN - 1] = net::NETD_QEMU;
    }
    #[cfg(feature = "busybox-tests-layer")]
    {
        table[11] = table[7];
        table[11].waits = &[Wait {
            service: "layerd",
            deadline_ms: base::LAYERD_READY_MS,
        }];
        table[7] = pkg::LAYERD;
    }
    table
};
#[cfg(all(
    feature = "table-busybox-dialog",
    not(feature = "busybox-tests"),
    not(feature = "budgets-burner")
))]
pub const TABLE: &[Record] = ramfs::BUSYBOX_DIALOG_TABLE;
#[cfg(all(feature = "table-busybox-dialog", feature = "budgets-burner"))]
pub const TABLE: &[Record] = ramfs::BUDGETS_PROC_TABLE;
#[cfg(feature = "table-busybox-dialog-data")]
pub const TABLE: &[Record] = ramfs::BUSYBOX_DIALOG_DATA_TABLE;
#[cfg(feature = "table-doom")]
pub const TABLE: &[Record] = doom::TABLE;
#[cfg(feature = "table-doom-free")]
pub const TABLE: &[Record] = doom::FREE_TABLE;
#[cfg(feature = "table-lvgl")]
pub const TABLE: &[Record] = lvgl::TABLE;
#[cfg(feature = "table-frame")]
pub const TABLE: &[Record] = frame::TABLE;
#[cfg(feature = "table-base")]
pub const TABLE: &[Record] = base::BASE_TABLE;
#[cfg(feature = "table-posix-dialog")]
pub const TABLE: &[Record] = ramfs::POSIX_DIALOG_TABLE;
#[cfg(feature = "table-posix-dialog-vz")]
pub const TABLE: &[Record] = vz::POSIX_DIALOG_TABLE;
#[cfg(feature = "vz")]
pub const TABLE: &[Record] = vz::TABLE;
#[cfg(feature = "table-posix-abi-vz")]
pub const TABLE: &[Record] = vz::POSIX_ABI_TABLE;
#[cfg(feature = "table-busybox-dialog-vz")]
pub const TABLE: &[Record] = vz::BUSYBOX_DIALOG_TABLE;
#[cfg(feature = "table-pi5")]
pub const TABLE: &[Record] = pi5::TABLE;
#[cfg(all(feature = "table-aws", not(feature = "table-aws-vpn")))]
pub const TABLE: &[Record] = aws::TABLE;
#[cfg(feature = "table-aws-vpn")]
pub const TABLE: &[Record] = aws::VPN_TABLE;
#[cfg(feature = "table-aws-qemu")]
pub const TABLE: &[Record] = aws::QEMU_TABLE;
#[cfg(feature = "table-shutdown")]
pub const TABLE: &[Record] = shutdown::TABLE;
#[cfg(feature = "table-stop-handlers")]
pub const TABLE: &[Record] = shutdown::STOP_TABLE;
#[cfg(feature = "table-stop-count")]
pub const TABLE: &[Record] = shutdown::STOP_COUNT_TABLE;
#[cfg(feature = "table-timer-storm")]
pub const TABLE: &[Record] = shutdown::TIMER_STORM_TABLE;
#[cfg(feature = "table-power-button")]
pub const TABLE: &[Record] = shutdown::POWER_BUTTON_TABLE;
#[cfg(feature = "table-mac")]
pub const TABLE: &[Record] = mac::TABLE;
pub use crate::resolve::table;
/// The platform a table with places by function (`At`) resolves them on.
#[cfg(feature = "table-aws")]
pub const PLATFORM: Option<crate::resolve::Platform> = Some(aws::PLATFORM);
#[cfg(all(
    any(feature = "nvme-store", feature = "table-aws-qemu"),
    not(feature = "table-aws")
))]
pub const PLATFORM: Option<crate::resolve::Platform> = Some(pkg::QEMU_PLATFORM);
#[cfg(not(any(
    feature = "table-aws",
    feature = "table-aws-qemu",
    feature = "nvme-store"
)))]
pub const PLATFORM: Option<crate::resolve::Platform> = None;
#[cfg(feature = "table-rtbench-vz")]
pub const TABLE: &[Record] = vz::RTBENCH_TABLE;
#[cfg(feature = "table-rtbench-posix")]
pub const TABLE: &[Record] = ramfs::RTBENCH_POSIX_TABLE;
#[cfg(feature = "table-rtbench-posix-vz")]
pub const TABLE: &[Record] = vz::RTBENCH_POSIX_TABLE;
#[cfg(feature = "table-test")]
pub const TABLE: &[Record] = test::TABLE;
#[cfg(feature = "table-late-connect")]
pub const TABLE: &[Record] = late::TABLE;
#[cfg(feature = "table-watch-slow")]
pub const TABLE: &[Record] = watch_slow::TABLE;
#[cfg(feature = "table-ping-flood")]
pub const TABLE: &[Record] = ping_flood::TABLE;
#[cfg(feature = "table-never-policy")]
pub const TABLE: &[Record] = never::TABLE;
#[cfg(feature = "table-cycle")]
pub const TABLE: &[Record] = cycle::TABLE;
#[cfg(feature = "table-ceiling")]
pub const TABLE: &[Record] = ceiling::TABLE;
#[cfg(feature = "table-budget-journal")]
pub const TABLE: &[Record] = journal::TABLE;
#[cfg(feature = "table-tty")]
pub const TABLE: &[Record] = ramfs::TTY_TABLE;
#[cfg(feature = "table-console-lines")]
pub const TABLE: &[Record] = console_lines::TABLE;
#[cfg(feature = "table-console-flood")]
pub const TABLE: &[Record] = console_flood::TABLE;
#[cfg(feature = "table-screen")]
pub const TABLE: &[Record] = screen::TABLE;
#[cfg(feature = "table-pc-probe")]
pub const TABLE: &[Record] = pc_probe::TABLE;
#[cfg(feature = "table-tty-vz")]
pub const TABLE: &[Record] = vz::TTY_TABLE;
#[cfg(feature = "table-tty-steps")]
pub const TABLE: &[Record] = ramfs::TTY_STEPS_TABLE;
#[cfg(feature = "table-service-budget")]
pub const TABLE: &[Record] = ramfs::SERVICE_BUDGET_TABLE;
#[cfg(feature = "table-service-budget-core")]
pub const TABLE: &[Record] = ramfs::SERVICE_BUDGET_CORE_TABLE;
#[cfg(feature = "table-posix-tty")]
pub const TABLE: &[Record] = ramfs::POSIX_TTY_TABLE;
#[cfg(feature = "table-posix-tty-vz")]
pub const TABLE: &[Record] = vz::POSIX_TTY_TABLE;
#[cfg(feature = "table-entropy")]
pub const TABLE: &[Record] = entropy::TABLE;
#[cfg(feature = "table-entropy-vz")]
pub const TABLE: &[Record] = entropy::VZ_TABLE;
#[cfg(feature = "table-entropy-seed")]
pub const TABLE: &[Record] = entropy::SEED_TABLE;
#[cfg(feature = "table-gpu")]
pub const TABLE: &[Record] = gpu::TABLE;
#[cfg(feature = "table-comp")]
pub const TABLE: &[Record] = comp::TABLE;
#[cfg(feature = "table-focus")]
pub const TABLE: &[Record] = focus::TABLE;
#[cfg(feature = "table-focus-wm")]
pub const TABLE: &[Record] = focus::WM_TABLE;
#[cfg(feature = "table-focus-top")]
pub const TABLE: &[Record] = focus::TOP_TABLE;
#[cfg(feature = "table-net")]
pub const TABLE: &[Record] = net::NET_TABLE;
#[cfg(feature = "table-net-probe")]
pub const TABLE: &[Record] = net::NET_PROBE_TABLE;
#[cfg(feature = "table-net-traced")]
pub const TABLE: &[Record] = net::NET_TRACED_TABLE;
#[cfg(all(feature = "table-net-relay", not(feature = "probe-beat-spin")))]
pub const TABLE: &[Record] = net::NET_RELAY_TABLE;
#[cfg(all(feature = "table-net-relay", feature = "probe-beat-spin"))]
pub const TABLE: &[Record] = net::NET_RELAY_FIFO_TABLE;
#[cfg(feature = "table-net-relay-data")]
pub const TABLE: &[Record] = net::NET_RELAY_DATA_TABLE;
#[cfg(feature = "table-net-relay-traced")]
pub const TABLE: &[Record] = net::NET_RELAY_TRACED_TABLE;
#[cfg(all(feature = "table-vpn", not(feature = "table-aws")))]
pub const TABLE: &[Record] = net::VPN_TABLE;
#[cfg(feature = "table-nginx-cache")]
pub const TABLE: &[Record] = net::NGINX_CACHE_TABLE;
#[cfg(feature = "table-net-vz")]
pub const TABLE: &[Record] = net::NET_VZ_TABLE;
#[cfg(feature = "table-net-vz2")]
pub const TABLE: &[Record] = net::NET_VZ2_TABLE;
#[cfg(feature = "table-bench-vz")]
pub const TABLE: &[Record] = bench::BENCH_VZ_TABLE;
#[cfg(feature = "table-bench-pinned-vz")]
pub const TABLE: &[Record] = bench::BENCH_PINNED_VZ_TABLE;
#[cfg(feature = "table-bench-cpu0-vz")]
pub const TABLE: &[Record] = bench::BENCH_CPU0_VZ_TABLE;
#[cfg(feature = "table-bench-fast-vz")]
pub const TABLE: &[Record] = bench::BENCH_FAST_VZ_TABLE;
#[cfg(feature = "table-bench-fast-switch-vz")]
pub const TABLE: &[Record] = bench::BENCH_FAST_SWITCH_VZ_TABLE;
#[cfg(feature = "table-bench-fast-switch-pinned-vz")]
pub const TABLE: &[Record] = bench::BENCH_FAST_SWITCH_PINNED_VZ_TABLE;
#[cfg(feature = "table-net-probe-two")]
pub const TABLE: &[Record] = net::NET_PROBE_TWO_TABLE;
#[cfg(feature = "table-net-two")]
pub const TABLE: &[Record] = net::NET_TWO_TABLE;
#[cfg(feature = "table-pci-walk-vz")]
pub const TABLE: &[Record] = vz::PCI_WALK_TABLE;
#[cfg(feature = "table-pci-walk-qemu")]
pub const TABLE: &[Record] = pkg::PCI_WALK_QEMU_TABLE;
#[cfg(all(feature = "table-blk-probe", not(feature = "sd-disk")))]
pub const TABLE: &[Record] = pkg::BLK_PROBE_TABLE;
#[cfg(all(feature = "table-blk-probe", feature = "sd-disk"))]
pub const TABLE: &[Record] = pkg::BLK_PROBE_SD_TABLE;
#[cfg(feature = "table-blk-probe-nvme")]
pub const TABLE: &[Record] = pkg::BLK_PROBE_NVME_TABLE;
#[cfg(all(feature = "table-data-probe", not(feature = "sd-disk")))]
pub const TABLE: &[Record] = pkg::DATA_PROBE_TABLE;
#[cfg(all(feature = "table-data-probe", feature = "sd-disk"))]
pub const TABLE: &[Record] = pkg::DATA_PROBE_SD_TABLE;
#[cfg(feature = "table-datakey-probe")]
pub const TABLE: &[Record] = if cfg!(feature = "probe-beat-spin") {
    pkg::DATAKEY_SPIN_TABLE
} else {
    pkg::DATAKEY_PROBE_TABLE
};
#[cfg(feature = "table-store-probe")]
pub const TABLE: &[Record] = pkg::STORE_PROBE_TABLE;
#[cfg(feature = "table-init-wait")]
pub const TABLE: &[Record] = pkg::INIT_WAIT_TABLE;
#[cfg(feature = "table-pkg-slot")]
pub const TABLE: &[Record] = pkg::PKG_SLOT_TABLE;
#[cfg(feature = "table-input")]
pub const TABLE: &[Record] = input::TABLE;
#[cfg(feature = "table-usb-input")]
pub const TABLE: &[Record] = usb::TABLE;
#[cfg(feature = "table-usb-compositor")]
pub const TABLE: &[Record] = usb::COMPOSITOR_TABLE;
#[cfg(feature = "table-posix-random")]
pub const TABLE: &[Record] = ramfs::POSIX_RANDOM_TABLE;
#[cfg(feature = "table-posix-random-restart")]
pub const TABLE: &[Record] = ramfs::POSIX_RANDOM_RESTART_TABLE;
#[cfg(feature = "table-posix-random-rejoin")]
pub const TABLE: &[Record] = ramfs::POSIX_RANDOM_REJOIN_TABLE;
#[cfg(feature = "table-posix-random-limit")]
pub const TABLE: &[Record] = ramfs::POSIX_RANDOM_LIMIT_TABLE;
#[cfg(feature = "table-posix-random-net")]
pub const TABLE: &[Record] = net::POSIX_RANDOM_NET_TABLE;
#[cfg(feature = "table-posix-random-net2")]
pub const TABLE: &[Record] = net::POSIX_RANDOM_NET2_TABLE;
#[cfg(feature = "table-posix-display")]
pub const TABLE: &[Record] = ramfs::POSIX_DISPLAY_TABLE;
#[cfg(feature = "table-data-posix")]
pub const TABLE: &[Record] = ramfs::DATA_POSIX_TABLE;
#[cfg(feature = "table-layer-names")]
pub const TABLE: &[Record] = ramfs::LAYER_NAMES_TABLE;
#[cfg(feature = "table-layer-posix")]
pub const TABLE: &[Record] = ramfs::LAYER_POSIX_TABLE;
#[cfg(feature = "table-layer-ash")]
pub const TABLE: &[Record] = ramfs::LAYER_ASH_TABLE;
#[cfg(feature = "table-posix-window")]
pub const TABLE: &[Record] = window::TABLE;
#[cfg(feature = "table-window-so")]
pub const TABLE: &[Record] = window::SO_TABLE;
#[cfg(feature = "table-window-poll")]
pub const TABLE: &[Record] = window::POLL_TABLE;
#[cfg(feature = "table-desk")]
pub const TABLE: &[Record] = desk::TABLE;
#[cfg(feature = "table-desk-many")]
pub const TABLE: &[Record] = desk::MANY_TABLE;
#[cfg(feature = "table-desk-sixteen")]
pub const TABLE: &[Record] = desk::SIXTEEN_TABLE;
#[cfg(feature = "table-desk-manual")]
pub const TABLE: &[Record] = desk::MANUAL_TABLE;
#[cfg(feature = "table-wfc")]
pub const TABLE: &[Record] = wfc::TABLE;
#[cfg(feature = "table-wfc-steps")]
pub const TABLE: &[Record] = wfc::STEPS_TABLE;
#[cfg(feature = "table-wfd")]
pub const TABLE: &[Record] = wfd::TABLE;
#[cfg(feature = "table-wfd-steps")]
pub const TABLE: &[Record] = wfd::STEPS_TABLE;
#[cfg(feature = "table-display")]
pub const TABLE: &[Record] = ramfs::DISPLAY_TABLE;
#[cfg(feature = "table-fstack-probe")]
pub const TABLE: &[Record] = fstack::FSTACK_TABLE;
#[cfg(feature = "table-fstack-device")]
pub const TABLE: &[Record] = fstack::FSTACK_DEVICE_TABLE;
#[cfg(feature = "table-fast-nginx")]
pub const TABLE: &[Record] = fstack::FAST_NGINX_TABLE;
#[cfg(feature = "table-fast-nginx-vz")]
pub const TABLE: &[Record] = fstack::FAST_NGINX_VZ_TABLE;
#[cfg(feature = "table-fast-scale")]
pub const TABLE: &[Record] = fstack::FAST_SCALE_TABLE;
#[cfg(feature = "table-fast-scale-vz")]
pub const TABLE: &[Record] = fstack::FAST_SCALE_VZ_TABLE;
#[cfg(feature = "table-fast-switch")]
pub const TABLE: &[Record] = fstack::FAST_SWITCH_TABLE;
#[cfg(feature = "table-fast-switch-vz")]
pub const TABLE: &[Record] = fstack::FAST_SWITCH_VZ_TABLE;
#[cfg(feature = "table-fast-switch-scale")]
pub const TABLE: &[Record] = fstack::FAST_SWITCH_SCALE_TABLE;
#[cfg(feature = "table-fast-switch-scale-vz")]
pub const TABLE: &[Record] = fstack::FAST_SWITCH_SCALE_VZ_TABLE;
#[cfg(feature = "table-posix-map-big")]
pub const TABLE: &[Record] = ramfs::POSIX_MAP_BIG_TABLE;

/// The phase of the first heartbeat of the record named `name` in `table`, in microseconds: its
/// number among the services of the table times its period over their count. The services of a
/// period then beat at instants a period over their count apart, and a record keeps its instant
/// through a late start, a restart and a new registration. A record that is no service, and a name
/// that is not in the table, have 0.
pub fn phase_us(table: &[Record], name: &str) -> u32 {
    let mut number = 0u64;
    let mut count = 0u64;
    let mut mine = None;
    for r in table {
        if let Kind::Service(w) = r.kind {
            if r.name == name && mine.is_none() {
                mine = Some((number, w.period_ns));
            }
            number += 1;
            count += 1;
        }
    }
    match mine {
        Some((number, period)) if count != 0 => {
            u32::try_from(number * period / count / 1_000).unwrap_or(0)
        }
        _ => 0,
    }
}

/// Every table of the images but the bench table and the ring of locks
/// (feature-gated tables are listed as they stand in a build with no
/// feature).
pub const ALL_TABLES: &[&[Record]] = &[
    normal::TABLE,
    cycle::TABLE,
    ceiling::TABLE,
    test::TABLE,
    late::TABLE,
    never::TABLE,
    doom::TABLE,
    doom::FREE_TABLE,
    base::BASE_TABLE,
    gpu::TABLE,
    comp::TABLE,
    focus::TABLE,
    focus::WM_TABLE,
    focus::TOP_TABLE,
    desk::TABLE,
    desk::MANY_TABLE,
    desk::SIXTEEN_TABLE,
    desk::MANUAL_TABLE,
    input::TABLE,
    usb::TABLE,
    usb::COMPOSITOR_TABLE,
    entropy::TABLE,
    entropy::VZ_TABLE,
    console_lines::TABLE,
    console_flood::TABLE,
    screen::TABLE,
    pc_probe::TABLE,
    fstack::FSTACK_TABLE,
    fstack::FSTACK_DEVICE_TABLE,
    fstack::FAST_NGINX_TABLE,
    fstack::FAST_NGINX_VZ_TABLE,
    fstack::FAST_SCALE_TABLE,
    fstack::FAST_SCALE_VZ_TABLE,
    fstack::FAST_SWITCH_TABLE,
    fstack::FAST_SWITCH_VZ_TABLE,
    fstack::FAST_SWITCH_SCALE_TABLE,
    fstack::FAST_SWITCH_SCALE_VZ_TABLE,
    ramfs::POSIX_MAP_BIG_TABLE,
    aws::TABLE,
    aws::QEMU_TABLE,
    pi5::TABLE,
    pi5::RADIO_TABLE,
    net::NET_TABLE,
    net::NET_TRACED_TABLE,
    net::NET_RELAY_TABLE,
    net::NET_RELAY_DATA_TABLE,
    net::NET_RELAY_TRACED_TABLE,
    net::NET_TWO_TABLE,
    net::NET_VZ_TABLE,
    net::NET_VZ2_TABLE,
    net::NET_PROBE_TABLE,
    net::NGINX_CACHE_TABLE,
    net::NET_PROBE_TWO_TABLE,
    vz::TABLE,
    vz::PCI_WALK_TABLE,
    pkg::PCI_WALK_QEMU_TABLE,
    pkg::BLK_PROBE_TABLE,
    pkg::BLK_PROBE_SD_TABLE,
    vz::POSIX_ABI_TABLE,
    vz::POSIX_NATIVE_TABLE,
    vz::BUSYBOX_DIALOG_TABLE,
    vz::POSIX_TTY_TABLE,
    vz::POSIX_DIALOG_TABLE,
    vz::RTBENCH_TABLE,
    vz::RTBENCH_POSIX_TABLE,
    vz::TTY_TABLE,
    ramfs::TABLE,
    ramfs::BUSYBOX_TABLE,
    ramfs::BUSYBOX_DIALOG_TABLE,
    #[cfg(any(feature = "budgets-burner", test))]
    ramfs::BUDGETS_PROC_TABLE,
    ramfs::POSIX_TTY_TABLE,
    ramfs::POSIX_DIALOG_TABLE,
    ramfs::POSIX_FILES_TABLE,
    ramfs::LAYER_PROBE_TABLE,
    ramfs::POSIX_ABI_TABLE,
    ramfs::RELIBC_TABLE,
    ramfs::POSIX_PROCS_TABLE,
    ramfs::POSIX_SHARES_TABLE,
    ramfs::POSIX_STEPS_TABLE,
    ramfs::OS_TEST_TABLE,
    ramfs::RELIBC_THREADS_TABLE,
    ramfs::CXX_PROBE_TABLE,
    ramfs::RTBENCH_POSIX_TABLE,
    ramfs::TTY_TABLE,
    ramfs::TTY_STEPS_TABLE,
    ramfs::SERVICE_BUDGET_TABLE,
    ramfs::POSIX_RANDOM_TABLE,
    ramfs::POSIX_RANDOM_RESTART_TABLE,
    net::POSIX_RANDOM_NET_TABLE,
    net::POSIX_RANDOM_NET2_TABLE,
    ramfs::POSIX_DISPLAY_TABLE,
    ramfs::DATA_POSIX_TABLE,
    ramfs::LAYER_NAMES_TABLE,
    ramfs::LAYER_POSIX_TABLE,
    ramfs::LAYER_ASH_TABLE,
    ramfs::DISPLAY_TABLE,
    ramfs::LOADER_CHANNELS_TABLE,
    ramfs::POSIX_POLL_TABLE,
    ramfs::POSIX_SOCK_TABLE,
    ramfs::POSIX_IPC_TABLE,
    ramfs::POSIX_PTY_TABLE,
    net::VPN_TABLE,
];

/// The bytes that only an init built with the feature `aws-otel` carries: `cargo xtask aws
/// release` refuses a disk that holds them.
#[cfg(feature = "aws-otel")]
#[used]
pub static DEBUG_OTEL_MARK: [u8; 18] = *b"stafeto-debug-otel";

/// The bytes that only an init built with the feature `debugger-mark` carries: `cargo xtask aws
/// release` refuses a disk that holds them.
#[cfg(feature = "debugger-mark")]
#[used]
pub static DEBUGGER_MARK: [u8; 21] = *b"stafeto-debug-gdbstub";

/// The bytes that only an init built with the feature `unarmed-mark` carries, an init that
/// `--no-watchdog` left unarmed in an image that ships: its disk is refused like the debug one.
#[cfg(feature = "unarmed-mark")]
#[used]
pub static DEBUG_UNARMED_MARK: [u8; 25] = *b"stafeto-debug-no-watchdog";

#[cfg(test)]
mod tests {
    /// The VPN image runs on one vCPU: every budget of its tables stands on CPU 0, and their
    /// sum stays within the share.
    #[test]
    fn the_vpn_tables_hold_one_cpu() {
        for (table, share) in [(net::VPN_TABLE, 705_000), (aws::VPN_TABLE, 720_000)] {
            let mut ppm = CPU0_RESERVE_PPM;
            for r in table {
                for b in r.budgets {
                    assert_eq!(b.cpu, 0, "{}/{}", r.name, b.name);
                    if b.takes_share(r.priority) {
                        ppm += b.share_ppm();
                    }
                }
            }
            assert_eq!(ppm, share);
            assert!(ppm <= BUDGET_SHARE_MAX_PPM);
        }
    }

    #[test]
    fn only_the_native_vpn_client_gets_a_port_mark() {
        check(net::VPN_TABLE).unwrap();
        assert_eq!(net::WGD.connects, &[NET_SERVICE, ENTROPY_SERVICE]);
        assert!(!BOOT_PROFILE_CLIENTS.contains(&net::WGD.name));
        assert_eq!(start_data_names(&net::WGD), 4);
        let mut grants = 0;
        for records in all_tables() {
            for r in records {
                for target in r.connects {
                    if let Some(mark) = vpn_mark(r, target.as_bytes(), 17) {
                        assert_eq!((r.name, *target), ("wgd", NET_SERVICE));
                        assert_eq!(proto_init::vpn_generation(mark | 42), Some(17));
                        assert!(
                            records
                                .iter()
                                .map(|r| r.name)
                                .eq(net::VPN_TABLE.iter().map(|r| r.name))
                        );
                        grants += 1;
                    }
                }
            }
        }
        assert_eq!(grants, 1);
        let posix = Record {
            connects: &[PROCESS_SERVICE, NET_SERVICE],
            ..net::WGD
        };
        assert_eq!(vpn_mark(&posix, b"net", 0), None);
    }
    #[cfg(feature = "timeline")]
    #[test]
    fn timeline_gate_has_one_writer() {
        let mut table = pc_probe::TABLE.to_vec();
        assert!(check(&table).is_ok());
        table[1].timeline = Some(TimelineRole::Reader);
        assert!(matches!(check(&table), Err(TableError::MultipleReaders)));
    }
    /// `ALL_TABLES`, the ring of locks and the probe of the journal, whose modules only a test
    /// build or their features have.
    fn all_tables() -> Vec<&'static [Record]> {
        let mut tables = ALL_TABLES.to_vec();
        tables.push(journal::TABLE);
        tables.push(lock_ring::TABLE);
        tables
    }

    /// A silent service that is never restarted resets the AWS machine only when the record is
    /// essential: the services whose loss costs one facility are the three below, and every other
    /// service of every table is essential.
    #[test]
    fn the_records_that_are_not_essential_are_the_named_three() {
        let mut optional = std::collections::BTreeSet::new();
        for table in all_tables() {
            for r in table.iter().filter(|r| !r.essential) {
                optional.insert(r.program);
            }
        }
        // `svc` is the record `spare` of the probe of the policy for a silent service.
        assert_eq!(
            optional.into_iter().collect::<Vec<_>>(),
            ["datakey", "mem-blk", "pkgd", "svc"]
        );
    }

    /// No two services of one period share a phase window in any table: the first heartbeats of
    /// the records of a period stand at least `PHASE_WINDOW_US` (1 ms) apart. That is all the test
    /// holds: services of different periods can still coincide, and the steps of services 1 ms
    /// apart can still run into each other under load. The phases are the numbers among the
    /// services times the period over their count, and they lie in the period.
    #[test]
    fn no_two_services_of_a_period_share_a_phase_window_in_any_table() {
        const PHASE_WINDOW_US: u64 = 1_000;
        let mut checked = 0;
        for table in all_tables() {
            let services: Vec<_> = table
                .iter()
                .filter_map(|r| r.watch().map(|w| (r.name, w.period_ns / 1_000)))
                .collect();
            for (i, (name, period)) in services.iter().enumerate() {
                let phase = u64::from(phase_us(table, name));
                assert!(
                    phase < *period || *period == 0,
                    "{name}: the phase is in its period"
                );
                for (other, other_period) in &services[i + 1..] {
                    if other_period != period {
                        continue;
                    }
                    let phase_other = u64::from(phase_us(table, other));
                    let apart = phase_other.abs_diff(phase);
                    let apart = apart.min(period - apart);
                    assert!(
                        apart >= PHASE_WINDOW_US,
                        "{name} and {other} stand {apart} us apart (period {period} us, {} services)",
                        services.len()
                    );
                    checked += 1;
                }
            }
        }
        assert!(checked > 0);
    }

    /// The first record of a table stands at 0, the others at their number over the count of
    /// services; a client and a name that is not there have 0.
    #[test]
    fn the_phase_of_a_record_is_its_number_over_the_count_of_services() {
        let table = pi5::TABLE;
        let services: Vec<_> = table.iter().filter(|r| r.watch().is_some()).collect();
        assert_eq!(phase_us(table, services[0].name), 0);
        let second = u64::from(phase_us(table, services[1].name));
        // Each record counts in its own period.
        let period_of_second = services[1].watch().unwrap().period_ns / 1_000;
        assert_eq!(second, period_of_second / services.len() as u64);
        assert_eq!(phase_us(table, "no such record"), 0);
    }

    /// The RAM file service redirects the name of the data volume only in a table that has the data
    /// service, and no other service gets the argument.
    #[test]
    fn the_mount_argument_goes_to_the_ram_service_of_a_table_with_the_data_service() {
        assert!(RAM_MOUNT_FIRST.starts_with(proto_fs::RAM_MOUNT_ARG));
        assert_eq!(&RAM_MOUNT_FIRST[proto_fs::RAM_MOUNT_ARG.len()..], b" ");
        assert_eq!(
            RAM_MOUNT_FIRST.strip_prefix(b"mount="),
            Some(&b"data "[..]),
            "the name is the one the POSIX layer routes"
        );
        let mut with = 0;
        for table in all_tables() {
            let has_data = table.iter().any(|record| record.name == DATA_SERVICE);
            let first = first_args(table, RAM_SERVICE);
            assert_eq!(!first.is_empty(), has_data);
            // The extra arguments take the place of the DMA addresses of the start data
            // (worker.rs): the RAM service has no DMA objects in any table.
            let ram = table.iter().find(|record| record.name == RAM_SERVICE);
            assert!(ram.is_none_or(|ram| ram.dma.is_empty() || first.is_empty()));
            with += usize::from(has_data);
            for record in table.iter().filter(|record| record.name != RAM_SERVICE) {
                assert!(first_args(table, record.name).is_empty(), "{}", record.name);
            }
        }
        assert!(with > 0);
    }

    /// The word `layered` goes with the mount in a table that has the layer service, and only there.
    #[test]
    fn the_layered_argument_goes_with_the_layer_service() {
        assert_eq!(
            RAM_LAYERED_FIRST,
            [RAM_MOUNT_FIRST, proto_fs::RAM_LAYERED_ARG, b" "]
                .concat()
                .as_slice()
        );
        let mut layered = 0;
        for table in all_tables() {
            let has_layer = table.iter().any(|record| record.name == LAYER_SERVICE);
            let first = first_args(table, RAM_SERVICE);
            assert_eq!(first == RAM_LAYERED_FIRST, has_layer, "{first:?}");
            // The layer service needs the data service: a layered root has the mount.
            assert!(!has_layer || first.starts_with(RAM_MOUNT_FIRST.trim_ascii_end()));
            layered += usize::from(has_layer);
        }
        assert!(layered > 0);
    }

    /// The CPU a thread is left on when the loader is asked nothing for it, and the CPU asked for the
    /// driver of the console, written out apart from `budget_cpu`.
    fn thread_cpu(log: bool, mask: u64) -> u8 {
        if log && mask & 0b0010 != 0 {
            1
        } else {
            mask.trailing_zeros() as u8
        }
    }

    /// The console's driver binds the kernel's log line at its start, one binding in the system
    /// for the first holder of KSTATS with a device window that asks (spec 9): in every table
    /// the record with `log` starts before the record with `trace`, the other holder.
    #[test]
    fn the_driver_that_binds_the_log_line_starts_before_the_other_holders_of_kstats() {
        let mut seen = 0;
        for table in all_tables() {
            let log = table.iter().position(|r| r.log);
            let trace = table.iter().position(|r| r.trace);
            if let (Some(log), Some(trace)) = (log, trace) {
                seen += 1;
                assert!(
                    log < trace,
                    "a record with `trace` starts before the driver"
                );
            }
        }
        assert!(seen > 0, "no table has both");
    }

    /// No service of an image that ships stands at the programs' level or just below it by a
    /// number of its own: a service that shares the CPU with the programs takes
    /// `levels::ORDINARY`, and the rest stand above them.
    #[test]
    fn no_service_of_a_released_image_stands_among_the_programs() {
        for table in [
            aws::TABLE,
            aws::TABLE_LAYERED,
            aws::VPN_TABLE,
            base::BASE_TABLE,
            pi5::TABLE,
        ] {
            for r in table {
                if matches!(r.kind, Kind::Service(_)) {
                    assert!(
                        !(28..=30).contains(&r.priority),
                        "{} at {}",
                        r.name,
                        r.priority
                    );
                }
            }
        }
    }

    /// Every record of every table whose program takes a budget at its start (the console drivers
    /// `uart` and `virtio-console`, whose record is the one with `log`, and every record with a
    /// budget `serve`) has the budget `rt::budget::SERVE` the program takes, with a `free` level
    /// below its priority, and for each set of CPUs that are up the budget stands on the CPU the
    /// instance's request thread does: a budget binds only to a thread of its own CPU (the cause of
    /// the console driver that died with INVALID_ARGS on two CPUs, where it stands on CPU 1).
    #[test]
    fn the_budget_a_program_takes_at_its_start_is_in_its_record_on_the_cpu_of_its_thread() {
        let mut drivers = 0;
        let mut served = 0;
        for table in all_tables() {
            for r in table {
                if matches!(r.program, "uart" | "virtio-console") {
                    drivers += 1;
                    assert!(
                        r.log && r.budgets.iter().any(|b| b.name == "serve") && r.free > 0,
                        "the console driver `{}` of a table has no budget `serve` or no free level",
                        r.name
                    );
                    assert!(r.free < r.priority, "{}", r.name);
                }
                let Some(serve) = r.budgets.iter().find(|b| b.name == "serve") else {
                    continue;
                };
                served += 1;
                // A record at level 1 has no level below it: its `free` is the ceiling (0), and
                // it runs at the floor whether or not it holds its budget (`cwrelay` in the
                // break `break-cwrelay-floor`).
                assert!(
                    (r.free > 0 && r.free < r.priority) || (r.priority == 1 && r.free == 0),
                    "{}",
                    r.name
                );
                for up in [0b0001u64, 0b0011, 0b0111, 0b1111] {
                    let (mask, _) = on_cpus(r.cpus, up);
                    let cpu = budget_cpu(r.log, mask, serve.cpu);
                    assert_eq!(cpu, thread_cpu(r.log, mask), "{} with CPUs {up:#b}", r.name);
                    assert!(mask >> cpu & 1 != 0, "{} with CPUs {up:#b}", r.name);
                }
            }
        }
        assert!(drivers > 20 && served > 40, "{drivers} {served}");
    }

    /// rtbench runs as init on QEMU, with all the memory, and as a client with a quota beside the
    /// console's driver on Apple VZ. Its first-touch row holds two lazy objects of `LAZY_PAGES`
    /// pages with every page taken, and the quota pays each: with less the touch faults.
    #[test]
    fn the_quota_of_rtbench_on_vz_pays_both_of_its_lazy_objects() {
        let source = include_str!("../../../tests/rtbench/src/main.rs");
        let pages: u64 = source
            .split("const LAZY_PAGES: usize = ")
            .nth(1)
            .and_then(|rest| rest.split(';').next())
            .and_then(|n| n.parse().ok())
            .expect("LAZY_PAGES in tests/rtbench");
        let record = vz::RTBENCH_TABLE
            .iter()
            .find(|record| record.name == "rtbench")
            .expect("the record of rtbench");
        // 256 pages over the two objects: the program, its stacks and its tables.
        assert!(record.quota >= (2 * pages + 256) * PAGE, "{}", record.quota);
    }

    /// The budget of the console driver, moved to CPU 1 where the driver stands on two or more
    /// CPUs, still fits the share of CPU 1 in every table, with what the table has there.
    #[test]
    fn the_console_drivers_budget_on_cpu_1_fits_the_share_of_that_cpu() {
        for table in all_tables() {
            let moved: Vec<Record> = table
                .iter()
                .map(|r| {
                    let mut r = *r;
                    if r.log {
                        let budgets: Vec<Budget> =
                            r.budgets.iter().map(|b| Budget { cpu: 1, ..*b }).collect();
                        r.budgets = Box::leak(budgets.into_boxed_slice());
                    }
                    r
                })
                .collect();
            assert!(check_budgets(&moved).is_ok());
        }
    }

    /// A budget may stand on every CPU the kernel takes, and on no CPU above them.
    #[test]
    fn a_budget_stands_on_any_cpu_of_the_kernel() {
        let record = *all_tables()
            .into_iter()
            .flatten()
            .find(|r| r.log)
            .expect("the record of the console driver");
        let on = |cpu: usize| {
            let budgets: Vec<Budget> = record
                .budgets
                .iter()
                .map(|b| Budget {
                    cpu: cpu as u8,
                    ..*b
                })
                .collect();
            assert!(!budgets.is_empty());
            let mut r = record;
            r.budgets = Box::leak(budgets.into_boxed_slice());
            check_budgets(&[r]).is_ok()
        };
        assert!(on(8));
        assert!(on(kboot::bootinfo::MAX_CPUS - 1));
        assert!(!on(kboot::bootinfo::MAX_CPUS));
    }

    /// A record of `nvme-blk` named `datadisk` always says which volume it may serve: a kind byte of
    /// 1 (serial) or 2 (EBS name) and a value, so an EC2 record can never fall back to `Any` by
    /// left-out arguments. Only the record `blk` may have no check.
    #[test]
    fn every_data_disk_record_names_the_identity_it_serves() {
        let mut tables = all_tables();
        tables.push(pkg::DATAKEY_PROBE_TABLE);
        tables.push(pkg::DATA_PROBE_TABLE);
        let mut seen = 0;
        for r in tables
            .into_iter()
            .flatten()
            .filter(|r| r.name == "datadisk")
        {
            if r.program != "nvme-blk" {
                continue;
            }
            seen += 1;
            let kind = r.args.first().copied();
            assert!(
                matches!(kind, Some(nvme_blk::WANT_SERIAL | nvme_blk::WANT_EBS_NAME)),
                "datadisk has no identity kind: {:?}",
                r.args
            );
            assert!(
                r.args.len() > 1 && r.args[1] != 0,
                "datadisk has an empty identity"
            );
        }
        assert!(seen > 0);
        // The record of EC2 asks for the EBS name `sdf`, its mirror on QEMU for a serial number.
        assert_eq!(&aws::DATADISK.args[..1], &[nvme_blk::WANT_EBS_NAME]);
        assert!(aws::TABLE.iter().any(|r| r.name == "datadisk"));
        assert!(aws::QEMU_TABLE.iter().any(|r| r.name == "datadisk"));
    }

    /// The own arguments of `nvme-blk` start after the physical address of each of its DMA objects,
    /// 8 bytes each: the offset its `Want::parse` reads at.
    #[test]
    fn the_identity_of_nvme_blk_follows_the_addresses_of_its_dma_objects() {
        assert_eq!(8 * pkg::NVME_QEMU_BLK.dma.len(), nvme_blk::ADDRESS_BYTES);
        assert_eq!(8 * pkg::NVME_QEMU_DATA.dma.len(), nvme_blk::ADDRESS_BYTES);
    }

    use super::*;

    const MS: u64 = 1_000_000;
    const WATCH: Watch = Watch {
        period_ns: 20 * MS,
        deadline_ns: 100 * MS,
    };

    /// A service of the program `svc` at `priority` under `ceiling`.
    const fn service(name: &'static str, priority: u8, ceiling: u8) -> Record {
        Record {
            name,
            program: "svc",
            kind: Kind::Service(WATCH),
            priority,
            ceiling,
            quota: 16 * PAGE,
            handle_limit: 16,
            restart: Restart::Always,
            console: false,
            log: false,
            trace: false,
            #[cfg(feature = "timeline")]
            timeline: None,
            windows: &[],
            bindings: &[],
            connects: &[],
            args: &[],
            dma: &[],
            pin_holders: 0,
            quiesce: &[],
            start: &[],
            release: &[],
            trusted: false,
            root: false,
            shares: Shares::CREATOR,
            cpus: GENERAL_CPUS,
            waits: &[],
            budgets: &[],
            free: 0,
            broken_after: None,
            safe: crate::table::Safety::No,
            follows_exit: None,
            calls_at: 0,
            band_calls: None,
            mac_alias: None,
            ssh_key: false,
            essential: true,
        }
    }

    /// A client with the console that connects to `connects`.
    const fn client(
        name: &'static str,
        priority: u8,
        ceiling: u8,
        connects: &'static [&'static str],
    ) -> Record {
        Record {
            kind: Kind::Client,
            restart: Restart::Never,
            console: true,
            connects,
            ..service(name, priority, ceiling)
        }
    }

    const RTC: Window = Window {
        name: "rtc",
        base: 0x0901_0000,
        len: PAGE,
        duplicate: false,
        write_combine: false,
        at: crate::table::At::Fixed,
    };
    const RTC_IRQ: Binding = Binding {
        name: "rtc-irq",
        line: 34,
        edge: false,
        of: None,
    };

    /// The layer session goes to one named client that connects to the RAM service.
    /// The two records that may stop the system are services of their own: one that connects
    /// to the process service would be a process under either name.
    #[test]
    fn a_record_that_may_stop_the_system_is_no_posix_process() {
        const POSIX: &[&str] = &[PROCESS_SERVICE];
        let power = Record {
            connects: POSIX,
            ..service(POWER_SERVICE, 30, 30)
        };
        assert!(matches!(
            check_power(&[power]),
            Err(TableError::Power {
                record: POWER_SERVICE
            })
        ));
        let process = client(PROCESS_SERVICE, 30, 30, &[]);
        assert!(matches!(
            check_power(&[process]),
            Err(TableError::Power {
                record: PROCESS_SERVICE
            })
        ));
        let fine = [
            service(POWER_SERVICE, 30, 30),
            service(PROCESS_SERVICE, 30, 30),
        ];
        assert!(check_power(&fine).is_ok());
    }

    #[test]
    fn layer_clients_are_one_non_posix_client_of_the_ram_service() {
        let ram = service("ramfs", 40, 40);
        let layer = client("layer-probe", 30, 30, &["ramfs"]);
        assert!(check(&[ram, layer]).is_ok());
        let blind = client("layer-probe", 30, 30, &[]);
        assert!(matches!(
            check(&[ram, blind]),
            Err(TableError::Layers {
                record: "layer-probe"
            })
        ));
        let posix = client("layer-probe", 30, 30, &["ramfs", PROCESS_SERVICE]);
        assert!(matches!(
            check(&[ram, service(PROCESS_SERVICE, 40, 40), posix]),
            Err(TableError::Layers {
                record: "layer-probe"
            })
        ));
        // The session is not the boot profile: the label of one is not the other's.
        assert!(!proto_fs::is_boot_profile(proto_fs::LAYERS | 1));
        assert!(!proto_fs::is_layers(proto_fs::BOOT_PROFILE | 1));
        assert!(layer_grant(&layer, RAM_LAYERS.as_bytes()));
        assert!(!layer_grant(&layer, RAM_SERVICE.as_bytes()));
        let other = client("other", 30, 30, &["ramfs"]);
        assert!(!layer_grant(&other, RAM_LAYERS.as_bytes()));
        assert!(!layer_grant(&posix, RAM_LAYERS.as_bytes()));
        assert!(LAYER_CLIENTS.contains(&"layer-probe"));
        assert!(!LAYER_CLIENTS.contains(&"ramfs-probe") && !LAYER_CLIENTS.contains(&NET_SERVICE));
    }

    /// The table of the test image of init (spec 15.2).
    const TEST: [Record; 10] = [
        service("sink", 40, 40),
        service("echo", 40, 40),
        Record {
            kind: Kind::Service(Watch {
                period_ns: 20 * MS,
                deadline_ns: 1000 * MS,
            }),
            ..service("slow", 40, 40)
        },
        Record {
            windows: &[RTC],
            bindings: &[RTC_IRQ],
            ..service("device", 40, 40)
        },
        service("crash", 35, 35),
        Record {
            kind: Kind::Service(Watch {
                period_ns: 20 * MS,
                deadline_ns: 300 * MS,
            }),
            connects: &["sink"],
            ..service("silent", 30, 32)
        },
        service("mute", 30, 30),
        client(
            "checker",
            30,
            30,
            &["sink", "echo", "slow", "device", "crash", "silent", "mute"],
        ),
        service("private", 20, 20),
        Record {
            quota: 1 << 40,
            ..service("hog", 20, 20)
        },
    ];

    /// The names of `table` in the order `check` gives.
    fn order_of(table: &[Record]) -> Vec<&'static str> {
        let order = check(table).expect("the table passes");
        order.as_slice().iter().map(|&p| table[p].name).collect()
    }

    /// `check` of a table of `r` alone, which stays for the test.
    fn check_one(r: Record) -> Result<Order, TableError<'static>> {
        check(Box::leak(Box::new([r])))
    }

    /// Why `check` refuses `table`, as init prints it.
    fn refused(table: &[Record]) -> String {
        check(table).expect_err("the table is refused").to_string()
    }

    #[test]
    fn native_vz_keeps_the_existing_paid_pool_and_hardware_owners() {
        let table = vz::POSIX_NATIVE_TABLE;
        check(table).unwrap();
        assert_eq!(table.len(), ramfs::POSIX_PROCS_TABLE.len() + 1);
        assert_eq!(table[0], vz::CONSOLE);
        assert_eq!(&table[1..6], &ramfs::POSIX_PROCS_TABLE[..5]);
        assert_eq!(table[6], entropy::RNG_VZ);
        assert_eq!(table[7], ramfs::POSIX_PROCS_TABLE[6]);
        assert_eq!(table[2].quota, ramfs::POSIX_PROCS_TABLE[1].quota);
    }

    #[test]
    fn loader_roots_keep_start_dependencies_and_allow_lower_service_levels() {
        let records = [
            Record {
                connects: &["ramfs", "clock"],
                ..service("posix", 48, 48)
            },
            service("ramfs", 40, 40),
            service("clock", 32, 32),
        ];
        assert_eq!(order_of(&records), ["ramfs", "clock", "posix"]);
        let ordinary = [
            Record {
                name: "ordinary",
                ..records[0]
            },
            records[1],
            records[2],
        ];
        assert!(matches!(
            check(&ordinary),
            Err(TableError::BelowClient { .. })
        ));
        let missing = [records[0], records[1]];
        assert!(matches!(check(&missing), Err(TableError::Unknown { .. })));
        let cycle = [
            records[0],
            records[1],
            Record {
                connects: &["posix"],
                ..records[2]
            },
        ];
        assert!(matches!(check(&cycle), Err(TableError::Cycle(_))));
    }

    /// Spec 2, 2: the process service at 52, the terminal at 50, the files
    /// and the pipes at 48, the clock no lower than the files (their client);
    /// a client of the terminal above 50 is refused by rule 6.6.
    #[test]
    fn the_services_stand_at_their_levels() {
        let table = ramfs::RTBENCH_POSIX_TABLE;
        assert!(check(table).is_ok());
        let level = |name: &str| table.iter().find(|r| r.name == name).unwrap().priority;
        assert_eq!(level("posix"), 52);
        assert_eq!(level("tty"), 50);
        assert_eq!((level("ramfs"), level("pipe")), (48, 48));
        assert!(level("clock") >= level("ramfs"));
        // Every record that is a POSIX process stays below the services.
        assert!(
            table
                .iter()
                .filter(|r| r.is_posix())
                .all(|r| r.ceiling < 40)
        );
        let mut raised = table.to_vec();
        raised.push(client("loud", 30, 53, &["tty"]));
        assert_eq!(
            refused(&raised),
            "tty at priority 50 is below the ceiling 53 of its client loud"
        );
        raised.pop();
        raised.push(client("fine", 30, 50, &["tty"]));
        assert!(check(&raised).is_ok());
    }

    #[test]
    fn a_good_table_passes_in_dependency_order() {
        let names: Vec<&str> = TEST.iter().map(|r| r.name).collect();
        assert_eq!(order_of(&TEST), names);
        // Services before their clients, the highest ceiling first, then
        // the order of the table.
        let mixed = [
            client("checker", 30, 30, &["echo"]),
            service("low", 20, 20),
            service("echo", 40, 40),
            service("mid", 30, 35),
            service("peer", 20, 20),
        ];
        assert_eq!(order_of(&mixed), ["echo", "mid", "checker", "low", "peer"]);
        // At one ceiling, a record waits for the services it connects to,
        // though the table puts it first.
        let level = [
            client("checker", 30, 30, &["silent"]),
            Record {
                connects: &["sink"],
                ..service("silent", 30, 30)
            },
            service("sink", 30, 30),
        ];
        assert_eq!(order_of(&level), ["sink", "silent", "checker"]);
        assert_eq!(order_of(&[]), [""; 0]);
    }

    #[test]
    fn a_cycle_is_refused_with_its_path() {
        let three = [
            Record {
                connects: &["b"],
                ..service("a", 40, 40)
            },
            Record {
                connects: &["c"],
                ..service("b", 40, 40)
            },
            Record {
                connects: &["a"],
                ..service("c", 40, 40)
            },
        ];
        assert_eq!(
            refused(&three),
            "the connections make a cycle: a -> b -> c -> a"
        );
        // The way into the cycle is no part of it.
        let tail = [
            Record {
                connects: &["a"],
                ..service("x", 40, 40)
            },
            Record {
                connects: &["b"],
                ..service("a", 40, 40)
            },
            Record {
                connects: &["a"],
                ..service("b", 40, 40)
            },
        ];
        let Err(TableError::Cycle(cycle)) = check(&tail) else {
            panic!("a cycle passed");
        };
        assert_eq!(cycle.names().collect::<Vec<_>>(), ["a", "b", "a"]);
    }

    #[test]
    fn a_self_connection_is_a_cycle() {
        let own = [
            service("echo", 40, 40),
            Record {
                connects: &["echo", "a"],
                ..service("a", 40, 40)
            },
        ];
        assert_eq!(refused(&own), "the connections make a cycle: a -> a");
    }

    #[test]
    fn a_server_below_its_client_is_refused() {
        let low = [
            service("echo", 30, 30),
            client("checker", 40, 40, &["echo"]),
        ];
        assert_eq!(
            refused(&low),
            "echo at priority 30 is below the ceiling 40 of its client checker"
        );
        // A client whose ceiling is above its base priority: the ceiling
        // counts.
        let raised = [
            service("echo", 35, 35),
            client("checker", 30, 40, &["echo"]),
        ];
        assert!(matches!(
            check(&raised),
            Err(TableError::BelowClient { ceiling: 40, .. })
        ));
        let level = [
            service("echo", 40, 40),
            client("checker", 30, 40, &["echo"]),
        ];
        assert!(check(&level).is_ok());
        // A service that connects to another is its client too.
        let services = [
            service("sink", 30, 30),
            Record {
                connects: &["sink"],
                ..service("silent", 30, 32)
            },
        ];
        assert!(matches!(
            check(&services),
            Err(TableError::BelowClient {
                service: "sink",
                client: "silent",
                ..
            })
        ));
    }

    /// Rule 6.6 holds a service to the `calls_at` of its client, the level of the client's threads
    /// that call services, and to its ceiling when `calls_at` is 0: the network service's
    /// switch at 58 calls none, so the file service at 48 stands high enough for the record
    /// (priority 48, ceiling 58, `calls_at` 48).
    #[test]
    fn a_service_is_held_to_the_calls_at_of_its_client() {
        let net = Record {
            connects: &["ramfs"],
            calls_at: 48,
            ..client("net", 48, 58, &["ramfs"])
        };
        let files = service("ramfs", 48, 48);
        assert!(check(&[files, net]).is_ok(), "{}", {
            check(&[files, net])
                .err()
                .map_or(String::new(), |e| e.to_string())
        });
        // With no `calls_at` the ceiling counts, and the file service is below it.
        let plain = Record { calls_at: 0, ..net };
        assert_eq!(
            refused(&[files, plain]),
            "ramfs at priority 48 is below the ceiling 58 of its client net"
        );
        // A service below the `calls_at` is refused, and the message names that level.
        assert_eq!(
            refused(&[service("ramfs", 47, 47), net]),
            "ramfs at priority 47 is below the ceiling 48 of its client net"
        );
        // The entropy service is called when the network service starts, from the first thread
        // at 48, so it stands at 48 too (the service starts again after a failure).
        assert!(matches!(
            check(&[
                service("ramfs", 48, 48),
                service("entropy", 36, 36),
                Record {
                    connects: &["ramfs", "entropy"],
                    ..net
                }
            ]),
            Err(TableError::BelowClient {
                service: "entropy",
                ..
            })
        ));
        assert!(
            check(&[
                service("ramfs", 48, 48),
                service("entropy", 48, 48),
                Record {
                    connects: &["ramfs", "entropy"],
                    ..net
                }
            ])
            .is_ok()
        );
    }

    /// `calls_at` is a level of the record's own threads: from its priority to its ceiling.
    #[test]
    fn a_calls_at_outside_the_levels_of_the_record_is_refused() {
        for calls_at in [47, 59, 63] {
            let r = Record {
                calls_at,
                ..client("net", 48, 58, &[])
            };
            assert!(
                matches!(check(&[r]), Err(TableError::CallsAt { .. })),
                "calls_at {calls_at}"
            );
        }
        for calls_at in [0, 48, 53, 58] {
            let r = Record {
                calls_at,
                ..client("net", 48, 58, &[])
            };
            assert!(check(&[r]).is_ok(), "calls_at {calls_at}");
        }
        let text = refused(&[Record {
            calls_at: 59,
            ..client("net", 48, 58, &[])
        }]);
        assert!(
            text.starts_with("net says its threads call services at 59"),
            "{text}"
        );
    }

    /// The tables with the network service: its record stands at 48 with the ceiling 58 (the
    /// switch's level), calls services at 48, and every service it connects to stands at or above
    /// that.
    #[test]
    fn the_network_service_calls_services_at_its_stack_level_and_they_stand_there() {
        for table in [aws::QEMU_TABLE, aws::TABLE, net::NET_VZ_TABLE] {
            let net = table
                .iter()
                .find(|r| r.name == NET_SERVICE)
                .expect("the table has the network service");
            assert_eq!(net.priority, levels::NETD_STACK0.level);
            assert_eq!(net.ceiling, levels::NETD_SWITCH.level);
            assert_eq!(net.calls_at, levels::NETD_STACK0.level);
            for to in net.connects {
                let service = table.iter().find(|r| r.name == *to).unwrap();
                assert!(
                    service.priority >= net.calls_at,
                    "{} stands at {}, below the {} the network service calls it at",
                    service.name,
                    service.priority,
                    net.calls_at
                );
            }
            assert!(check(table).is_ok());
        }
    }

    #[test]
    fn unknown_and_repeated_names_are_refused() {
        let twice = [service("echo", 40, 40), service("echo", 30, 30)];
        assert_eq!(refused(&twice), "the name echo comes twice");
        let unknown = [client("checker", 30, 30, &["nobody"])];
        assert_eq!(
            refused(&unknown),
            "checker connects to nobody, which is no record"
        );
        for bad in ["", "seventeen-bytes!!", "e\0cho"] {
            let table = [service("echo", 40, 40), service(bad, 40, 40)];
            assert_eq!(check(&table), Err(TableError::Name { place: 1 }), "{bad:?}");
        }
        assert!(check(&[service("sixteen-bytes!!!", 40, 40)]).is_ok());
        let names = [
            "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p", "q",
            "r", "s", "t",
        ];
        let many = names.map(|n| service(n, 40, 40));
        assert!(check(&many[..MAX_RECORDS]).is_ok());
        assert_eq!(
            refused(&many[..=MAX_RECORDS]),
            format!("{} records, at most {MAX_RECORDS}", MAX_RECORDS + 1)
        );
    }

    #[test]
    fn levels_leave_room_for_the_worker() {
        assert!(check(&[service("top", 58, 58)]).is_ok());
        assert!(check(&[service("low", 1, 58)]).is_ok());
        assert_eq!(
            refused(&[service("top", 61, 62)]),
            "top has priority 61 and ceiling 62: 1 <= priority <= ceiling <= 61"
        );
        for (priority, ceiling) in [(0, 20), (30, 20), (62, 62), (63, 63)] {
            let table = [service("bad", priority, ceiling)];
            assert!(
                matches!(check(&table), Err(TableError::Levels { .. })),
                "{priority} under {ceiling}"
            );
        }
        let high_client = [client("checker", 30, 62, &[])];
        assert!(matches!(
            check(&high_client),
            Err(TableError::Levels { .. })
        ));
    }

    #[test]
    fn watchdog_is_at_least_three_periods() {
        let with = |period_ns, deadline_ns| {
            [Record {
                kind: Kind::Service(Watch {
                    period_ns,
                    deadline_ns,
                }),
                ..service("echo", 40, 40)
            }]
        };
        assert!(check(&with(20 * MS, 60 * MS)).is_ok());
        assert!(check(&with(1, 3)).is_ok());
        assert_eq!(
            refused(&with(20 * MS, 60 * MS - 1)),
            "echo has a watchdog of 59999999 ns for heartbeats every 20000000 ns: at least three periods, of more than 0"
        );
        for (period, deadline) in [
            (20 * MS, 40 * MS),
            (0, 100 * MS),
            (0, 0),
            (u64::MAX, u64::MAX),
        ] {
            assert!(
                matches!(
                    check(&with(period, deadline)),
                    Err(TableError::Watchdog { .. })
                ),
                "{deadline} for {period}"
            );
        }
    }

    #[test]
    fn register_objects_fit_one_reply() {
        const W2: Window = Window {
            name: "rtc2",
            base: 0x0902_0000,
            len: PAGE,
            duplicate: false,
            write_combine: false,
            at: crate::table::At::Fixed,
        };
        const W3: Window = Window {
            name: "rtc3",
            base: 0x0903_0000,
            len: PAGE,
            duplicate: false,
            write_combine: false,
            at: crate::table::At::Fixed,
        };
        const B2: Binding = Binding {
            name: "irq2",
            line: 1019,
            edge: true,
            of: None,
        };
        let with = |windows: &'static [Window], bindings: &'static [Binding]| {
            [Record {
                windows,
                bindings,
                ..service("device", 40, 40)
            }]
        };
        assert!(check(&with(&[RTC, W2], &[RTC_IRQ, B2])).is_ok());
        assert_eq!(
            refused(&with(&[RTC, W2, W3], &[RTC_IRQ, B2])),
            "device has 5 windows and bindings, at most 4"
        );
        // Lines 32 to 1019.
        for line in [0, 31, 1020, u32::MAX] {
            let bad = [Binding { line, ..RTC_IRQ }];
            let table = [Record {
                bindings: Box::leak(Box::new(bad)),
                ..service("device", 40, 40)
            }];
            assert_eq!(
                check(&table),
                Err(TableError::Line {
                    record: "device",
                    line
                })
            );
        }
        let low = [Record {
            bindings: &[Binding {
                line: 32,
                ..RTC_IRQ
            }],
            ..service("device", 40, 40)
        }];
        assert!(check(&low).is_ok());
        // The names of a reply: each once, and names.
        let twice = with(
            &[RTC],
            &[Binding {
                name: "rtc",
                ..RTC_IRQ
            }],
        );
        assert!(matches!(
            check(&twice),
            Err(TableError::ObjectName { name: "rtc", .. })
        ));
        let empty = with(&[Window { name: "", ..RTC }], &[]);
        assert!(matches!(
            check(&empty),
            Err(TableError::ObjectName { name: "", .. })
        ));
    }

    #[test]
    fn windows_are_on_their_own_pages() {
        let with = |base, len| {
            let w = [Window {
                name: "rtc",
                base,
                len,
                duplicate: false,
                write_combine: false,
                at: crate::table::At::Fixed,
            }];
            check_one(Record {
                windows: Box::leak(Box::new(w)),
                ..service("device", 40, 40)
            })
        };
        assert!(with(0x0901_0000, PAGE).is_ok());
        assert!(with(0x0901_0000, 16 * PAGE).is_ok());
        for (base, len) in [
            (0x0901_0008, PAGE),
            (0x0901_0000, 0x100),
            (0x0901_0000, PAGE + 1),
            (0x0901_0000, 0),
        ] {
            assert_eq!(
                with(base, len),
                Err(TableError::Window {
                    record: "device",
                    name: "rtc"
                }),
                "{base:#x}, {len:#x}"
            );
        }
    }

    /// A write-combined window is over a BAR (`At::Bar`) and cannot be duplicated, and it is
    /// a name of the start data (with `msi`) and stays out of the reply to REGISTER: a record may hold
    /// four windows and bindings besides it (kernel decision llq, 2026-12-18).
    #[test]
    fn a_write_combined_window_is_over_a_bar_and_goes_in_the_start_data() {
        let bar = At::Bar {
            id: 0x1d0f_ec20,
            index: 0,
            bar: 2,
        };
        let combined = |at, duplicate| Window {
            name: "llq",
            base: 0,
            len: PAGE,
            duplicate,
            write_combine: true,
            at,
        };
        let with = |w: Window, rest: &'static [Window]| {
            let mut all = vec![w];
            all.extend_from_slice(rest);
            check_one(Record {
                windows: Box::leak(all.into_boxed_slice()),
                ..service("device", 40, 40)
            })
        };
        assert!(with(combined(bar, false), &[]).is_ok());
        let refused = Err(TableError::Window {
            record: "device",
            name: "llq",
        });
        assert_eq!(
            with(
                combined(
                    At::Config {
                        id: 0x1d0f_ec20,
                        index: 0
                    },
                    false
                ),
                &[]
            ),
            refused
        );
        assert_eq!(with(combined(bar, true), &[]), refused);
        // Room: four others besides the window, and `msi` is a name of its own.
        let others: &'static [Window] = Box::leak(Box::new([
            Window { name: "a", ..RTC },
            Window {
                name: "b",
                base: 0x0902_0000,
                ..RTC
            },
            Window {
                name: "c",
                base: 0x0903_0000,
                ..RTC
            },
            Window {
                name: "d",
                base: 0x0904_0000,
                ..RTC
            },
        ]));
        assert!(with(combined(bar, false), others).is_ok());
        let named_msi = Window { name: MSI, ..RTC };
        assert!(matches!(
            with(named_msi, &[]),
            Err(TableError::ObjectName { name: "msi", .. })
        ));
    }

    #[test]
    fn a_client_has_no_watchdog_and_serves_nobody() {
        let checker = client("checker", 30, 30, &["echo"]);
        assert_eq!(checker.watch(), None);
        assert!(checker.is_client());
        assert_eq!(service("echo", 40, 40).watch(), Some(WATCH));
        let with_window = [Record {
            windows: &[RTC],
            ..client("checker", 30, 30, &[])
        }];
        assert_eq!(
            refused(&with_window),
            "checker is a client with a window or a binding"
        );
        let with_binding = [Record {
            bindings: &[RTC_IRQ],
            ..client("checker", 30, 30, &[])
        }];
        assert!(matches!(
            check(&with_binding),
            Err(TableError::ClientObjects { .. })
        ));
        let served = [
            client("checker", 30, 30, &[]),
            Record {
                connects: &["checker"],
                ..service("echo", 40, 40)
            },
        ];
        assert_eq!(refused(&served), "echo connects to checker, a client");
        let clients = [
            client("shell", 20, 20, &[]),
            client("checker", 20, 20, &["shell"]),
        ];
        assert!(matches!(check(&clients), Err(TableError::ToClient { .. })));
    }

    #[test]
    fn own_arguments_handles_and_quota_have_limits() {
        let args = [7; OWN_ARGS_MAX + 1];
        let with = check_one;
        let own = |n: usize| Record {
            args: Box::leak(Box::new(args))[..n].as_ref(),
            ..service("echo", 40, 40)
        };
        assert!(with(own(OWN_ARGS_MAX)).is_ok());
        assert_eq!(
            with(own(OWN_ARGS_MAX + 1)).map_err(|e| e.to_string()),
            Err(format!(
                "echo has {} bytes of its own arguments, at most {OWN_ARGS_MAX}",
                OWN_ARGS_MAX + 1
            ))
        );
        let room = |handle_limit| Record {
            handle_limit,
            ..service("echo", 40, 40)
        };
        assert!(with(room(1)).is_ok());
        assert!(with(room(HANDLE_LIMIT_MAX)).is_ok());
        for limit in [0, HANDLE_LIMIT_MAX + 1] {
            assert!(matches!(
                with(room(limit)),
                Err(TableError::HandleLimit { .. })
            ));
        }
        let quota = |quota| Record {
            quota,
            ..service("echo", 40, 40)
        };
        assert!(with(quota(MIN_QUOTA)).is_ok());
        for bad in [MIN_QUOTA - PAGE, MIN_QUOTA + 1, 0] {
            assert!(matches!(with(quota(bad)), Err(TableError::Quota { .. })));
        }
    }

    /// A DMA object belongs to a trusted service and has the size of a
    /// contiguous object; its address counts among the own arguments; a
    /// write that stops the device lies on a word of a window of the
    /// record.
    #[test]
    fn dma_objects_and_quiesce_writes_have_limits() {
        const DMA: Dma = Dma {
            name: "dma",
            size: 16 * PAGE,
            uncached: true,
            duplicate: false,
        };
        const STOP: Write = Write {
            window: "rtc",
            offset: 4,
            bits: 32,
            value: 0,
            settled: u32::MAX,
            only_if: None,
            confirm: None,
        };
        let driver = |dma: &'static [Dma], trusted| Record {
            windows: &[RTC],
            dma,
            quiesce: &[STOP],
            trusted,
            ..service("driver", 40, 40)
        };
        assert!(check_one(driver(&[DMA], true)).is_ok());
        let gated = Record {
            quiesce: &[Write {
                only_if: Some(Gate {
                    window: "rtc",
                    offset: 4,
                    bits: 2,
                    stands: &[],
                }),
                ..STOP
            }],
            ..driver(&[DMA], true)
        };
        assert!(check_one(gated).is_ok());
        // A DMA object's name is a name of the start data: none twice, none
        // a window's or a binding's, and none init gives itself.
        for name in ["rtc", "log", "console", "trace"] {
            let d: &'static [Dma] = Box::leak(Box::new([Dma { name, ..DMA }]));
            assert!(
                matches!(
                    check_one(driver(d, true)),
                    Err(TableError::ObjectName { .. })
                ),
                "{name}"
            );
        }
        let twice = driver(&[DMA, DMA], true);
        assert!(matches!(
            check_one(twice),
            Err(TableError::ObjectName { .. })
        ));
        let byte = Record {
            quiesce: &[Write {
                offset: 0x15,
                bits: 8,
                ..STOP
            }],
            ..driver(&[DMA], true)
        };
        assert!(check_one(byte).is_ok());
        assert_eq!(
            check_one(driver(&[DMA], false)).map_err(|e| e.to_string()),
            Err(
                "driver has the DMA object dma: a trusted service's, of a power of two of pages up to 1024"
                    .into()
            )
        );
        for size in [3 * PAGE, 2048 * PAGE, PAGE + 1, 0] {
            let d: &'static [Dma] = Box::leak(Box::new([Dma { size, ..DMA }]));
            assert!(
                matches!(check_one(driver(d, true)), Err(TableError::Dma { .. })),
                "{size:#x}"
            );
        }
        let args = Box::leak(Box::new([7; OWN_ARGS_MAX - 7]));
        let crowded = Record {
            args: &args[..],
            ..driver(&[DMA], true)
        };
        assert!(matches!(check_one(crowded), Err(TableError::Args { .. })));
        for stop in [
            Write {
                window: "regs",
                ..STOP
            },
            Write { offset: 2, ..STOP },
            Write { bits: 16, ..STOP },
            Write {
                bits: 8,
                value: 0x100,
                ..STOP
            },
            Write {
                offset: PAGE - 2,
                ..STOP
            },
            Write {
                offset: PAGE,
                ..STOP
            },
            Write {
                only_if: Some(Gate {
                    window: "regs",
                    offset: 4,
                    bits: 2,
                    stands: &[],
                }),
                ..STOP
            },
            Write {
                only_if: Some(Gate {
                    window: "rtc",
                    offset: 2,
                    bits: 2,
                    stands: &[],
                }),
                ..STOP
            },
            // A word beside the gate on another page, and one that is no word.
            Write {
                only_if: Some(Gate {
                    window: "rtc",
                    offset: 4,
                    bits: 2,
                    stands: &[Stands {
                        offset: PAGE,
                        mask: 1,
                        value: 0,
                    }],
                }),
                ..STOP
            },
            Write {
                only_if: Some(Gate {
                    window: "rtc",
                    offset: 4,
                    bits: 2,
                    stands: &[Stands {
                        offset: 6,
                        mask: 1,
                        value: 0,
                    }],
                }),
                ..STOP
            },
        ] {
            let quiesce: &'static [Write] = Box::leak(Box::new([stop]));
            let r = Record {
                quiesce,
                ..driver(&[DMA], true)
            };
            assert!(
                matches!(check_one(r), Err(TableError::Quiesce { .. })),
                "{stop:?}"
            );
        }
    }

    /// The line of the key counts into the own arguments with its zero byte.
    #[test]
    fn the_key_of_the_user_counts_into_the_arguments() {
        let room = OWN_ARGS_MAX - crate::ssh_key::LINE_LEN - 1;
        let with = |len: usize| Record {
            args: Box::leak(vec![7; len].into_boxed_slice()),
            ssh_key: true,
            ..service("launcher", 40, 40)
        };
        assert!(check_one(with(room)).is_ok());
        assert!(matches!(
            check_one(with(room + 1)),
            Err(TableError::Args { .. })
        ));
    }

    /// No two records of a table hold windows on one page: a device window
    /// is a page, and a second device on it would share the registers of
    /// the first (spec 9). The page of the transports 0 to 6 and the
    /// network device is 0xa000000; the keyboard has 0xa001000 and the
    /// display device 0xa002000.
    #[test]
    fn no_two_records_of_a_table_share_a_device_page() {
        for table in [
            net::NET_TABLE,
            net::NET_PROBE_TABLE,
            net::NGINX_CACHE_TABLE,
            net::NET_VZ_TABLE,
            net::NET_VZ2_TABLE,
            bench::BENCH_VZ_TABLE,
            bench::BENCH_PINNED_VZ_TABLE,
            bench::BENCH_CPU0_VZ_TABLE,
            bench::BENCH_FAST_VZ_TABLE,
            net::NET_PROBE_TWO_TABLE,
            net::NET_TWO_TABLE,
            doom::TABLE,
            base::BASE_TABLE,
            gpu::TABLE,
            comp::TABLE,
            focus::TABLE,
            input::TABLE,
            entropy::TABLE,
            normal::TABLE,
        ] {
            let mut pages: Vec<(u64, &str)> = Vec::new();
            for r in table {
                for w in r.windows {
                    for page in (w.base / PAGE..(w.base + w.len) / PAGE).map(|p| p * PAGE) {
                        if let Some((_, other)) = pages.iter().find(|(p, _)| *p == page) {
                            panic!("{} and {other} share the page {page:#x}", r.name);
                        }
                        pages.push((page, r.name));
                    }
                }
            }
        }
    }

    /// The records of the network on VZ hold the numbers the service has
    /// (`netd::pci`), and their windows touch neither the pages of the
    /// console's function (device 5) and the entropy device's (6) nor the
    /// BARs of those two, which sit before the network's.
    #[test]
    fn the_network_records_of_vz_agree_with_the_service_and_leave_the_others_alone() {
        let record = net::NETD_VZ;
        let window = |name: &str| *record.windows.iter().find(|w| w.name == name).unwrap();
        let (ecam_base, ecam_len) = netd::pci::ecam_window(1);
        assert_eq!(
            (window("ecam").base, window("ecam").len),
            (ecam_base, ecam_len)
        );
        let (bar_base, bar_len) = netd::pci::bar_window(1);
        assert_eq!((window("bar").base, window("bar").len), (bar_base, bar_len));
        assert_eq!(record.bindings[0].line, netd::pci::line(0));
        assert_eq!(record.args[..8], netd::pci::function(0).to_le_bytes());
        // The stop: the reset through BAR 0 gated on decoding, then the
        // command word, at the offsets of device 0 inside the windows.
        assert_eq!(record.quiesce.len(), 2);
        assert_eq!(
            record.quiesce[0].offset,
            netd::pci::bar_offset(0) + netd::pci::DEVICE_STATUS
        );
        assert_eq!(
            record.quiesce[1].offset,
            netd::pci::ecam_offset(0) + COMMAND_WORD
        );
        let mut pages: Vec<(u64, &str)> = Vec::new();
        for r in net::NET_VZ_TABLE {
            for w in r.windows {
                for page in (w.base / PAGE..(w.base + w.len) / PAGE).map(|p| p * PAGE) {
                    if let Some((_, other)) = pages.iter().find(|(p, _)| *p == page) {
                        panic!("{} and {other} share the page {page:#x}", r.name);
                    }
                    pages.push((page, r.name));
                }
            }
        }
        assert!(pages.iter().any(|&(_, n)| n == "uart"));
        assert!(pages.iter().any(|&(_, n)| n == "rng"));
    }

    /// The record of one network device has the tails of the chains of receiving of a device that
    /// merges segments (`NETD_VZ_TSO`): 4 MiB, one contiguous object, after the two it always had; the
    /// other records have none (that of two devices has no room, its start data is full).
    #[test]
    fn the_record_of_one_network_device_has_the_tails_of_its_chains() {
        let names: Vec<_> = net::NETD_VZ_TSO.dma.iter().map(|d| d.name).collect();
        assert_eq!(names, ["dma", "net", "tails"]);
        assert_eq!(net::NETD_VZ_TSO.dma[..2], net::NETD.dma[..]);
        let tails = net::NETD_VZ_TSO.dma[2];
        assert_eq!(
            (tails.size, tails.uncached, tails.duplicate),
            (4 * 1024 * 1024, false, false)
        );
        assert_eq!(tails.size / PAGE, abi::MAX_CONTIGUOUS_PAGES);
        // QEMU's records keep the two objects (and the guest's memory); the record of two devices
        // has no room.
        for record in [net::NETD, net::NETD_VZ, net::NETD_VZ2, net::NETD_TWO] {
            assert!(!record.dma.iter().any(|d| d.name == "tails"));
        }
    }

    /// The record of two network devices holds the windows of both, the
    /// lines of both, and four names in all (REGISTER's reply gives at
    /// most `START_NAMES`).
    #[test]
    fn the_records_of_two_network_devices_have_four_names_and_the_numbers_of_the_service() {
        for record in [net::NETD_VZ2, net::NETD_TWO] {
            assert_eq!(record.windows.len() + record.bindings.len(), 4);
            assert_eq!(record.args.len(), 16);
            // The first device's objects as in the record of one device,
            // the second device's own: its queues and four objects of 4 MiB,
            // which the service hands on (DUPLICATE).
            assert_eq!(record.dma[..2], net::NETD.dma[..]);
            let names: Vec<_> = record.dma.iter().map(|d| d.name).collect();
            assert_eq!(
                names,
                ["dma", "net", "dma1", "net1a", "net1b", "net1c", "net1d"]
            );
            assert_eq!(
                (record.dma[2].size, record.dma[2].uncached),
                (8 * PAGE, true)
            );
            for d in &record.dma[3..] {
                assert_eq!((d.size, d.uncached), (4 * 1024 * 1024, false), "{}", d.name);
                assert_eq!(d.size / PAGE, abi::MAX_CONTIGUOUS_PAGES);
            }
            assert!(record.dma[2..].iter().all(|d| d.duplicate));
            assert!(!record.dma[..2].iter().any(|d| d.duplicate));
            // `console` and the seven objects: all the names start data has, so the
            // two-device records have no budgets (`net::NETD_VZ2`).
            assert_eq!(start_data_names(&record), 8);
            // The window of the second device can be copied; the first's
            // window on QEMU cannot.
            assert!(record.windows[record.windows.len() - 1].duplicate);
            // Each line has its own label, in the order of the bindings.
            assert_eq!(binding_label(&record, 0), Some(proto_init::BINDING_LABEL));
            assert_eq!(
                binding_label(&record, 1),
                Some(proto_init::BINDING_LABEL | 1)
            );
            assert_eq!(binding_label(&record, 2), None);
        }
        assert!(!net::NETD_TWO.windows[0].duplicate);
        // Only the network service declares a thread of its own for its first
        // line, and its ceiling is above its priority; its first line goes
        // through the second channel when one comes, the second line of a
        // record of two devices keeps its label, and no other service gets
        // the second channel.
        for record in [
            net::NETD,
            net::NETD_VZ,
            net::NETD_VZ_TSO,
            net::NETD_VZ2,
            net::NETD_TWO,
        ] {
            assert!(line_thread(&record), "{}", record.name);
            assert!(record.ceiling > record.priority);
            assert_eq!(binding_route(&record, 0, true), Through::Bound);
            assert_eq!(
                binding_route(&record, 0, false),
                match binding_label(&record, 0) {
                    Some(label) => Through::Labelled(label),
                    None => Through::Plain,
                }
            );
        }
        assert_eq!(
            binding_route(&net::NETD_TWO, 1, true),
            Through::Labelled(proto_init::BINDING_LABEL | 1)
        );
        assert_eq!(binding_route(&net::NETD, 1, true), Through::Plain);
        // An event of an MSI device reads back from its line; a line, or
        // a word with other high bits, names none.
        let rx = Binding::msi("irq", 0x10, 0);
        assert_eq!(rx.event(), Some((0x10, 0)));
        assert_eq!(
            Binding::msi("irqtx", 0xFFFF, 63).event(),
            Some((0xFFFF, 63))
        );
        assert_eq!(net::NETD.bindings[0].event(), None);
        let odd = Binding {
            line: MSI_EVENT | 0x4000_0000,
            ..rx
        };
        assert_eq!(odd.event(), None);
        assert_eq!(
            Binding {
                line: MSI_EVENT | 64,
                ..rx
            }
            .event(),
            None
        );
        assert_eq!(msi_events(&net::NETD_ITS, 0x10), 2);
        assert_eq!(msi_events(&net::NETD_ITS, 0x18), 0);
        assert_eq!(msi_events(&net::NETD, 0x10), 0);
        assert_eq!(check_record(&net::NETD_ITS), Ok(()));
        // The record of MSI-X binds both events through the second channel,
        // each with its label.
        assert!(line_thread(&net::NETD_ITS));
        for i in 0..2 {
            assert_eq!(
                binding_route(&net::NETD_ITS, i, true),
                Through::BoundLabelled(proto_init::binding_label(i))
            );
        }
        // Another service, or the same one with no room above its priority
        // or with no line, has none.
        assert!(!line_thread(&service("rng-like", 35, 36)));
        let flat = Record {
            ceiling: net::NETD.priority,
            ..net::NETD
        };
        assert!(!line_thread(&flat));
        let lineless = Record {
            bindings: &[],
            ..net::NETD
        };
        assert!(!line_thread(&lineless));
        assert_eq!(binding_route(&flat, 0, true), Through::Plain);
        // The records of one device bind their line through the channel.
        for record in [net::NETD, net::NETD_VZ] {
            assert_eq!(binding_label(&record, 0), None);
            assert!(record.windows.iter().all(|w| !w.duplicate));
        }
        let vz = net::NETD_VZ2;
        let (ecam, ecam_len) = netd::pci::ecam_window(2);
        let (bar, bar_len) = netd::pci::bar_window(2);
        assert_eq!((vz.windows[0].base, vz.windows[0].len), (ecam, ecam_len));
        assert_eq!((vz.windows[1].base, vz.windows[1].len), (bar, bar_len));
        assert_eq!(vz.bindings[0].line, netd::pci::line(0));
        assert_eq!(vz.bindings[1].line, netd::pci::line(1));
        assert_eq!(vz.args[8..], netd::pci::function(1).to_le_bytes());
        // Four writes: the reset through BAR 0 and the command word of
        // each device, at its own offsets in the windows.
        assert_eq!(vz.quiesce.len(), 4);
        assert_eq!(
            vz.quiesce[2].offset,
            netd::pci::bar_offset(1) + netd::pci::DEVICE_STATUS
        );
        assert_eq!(
            vz.quiesce[3].offset,
            netd::pci::ecam_offset(1) + COMMAND_WORD
        );
        assert_eq!(vz.quiesce[2].window, "bar");
        assert_eq!(vz.quiesce[3].window, "ecam");
        // Their windows and lines are those of the one-device record's,
        // extended.
        assert_eq!(vz.windows[0].base, net::NETD_VZ.windows[0].base);
        assert_eq!(vz.bindings[0], net::NETD_VZ.bindings[0]);
        // QEMU: the transports 7 and 14, lines 55 and 62, in two pages.
        let qemu = net::NETD_TWO;
        assert_eq!(qemu.windows[0].base, 0x0a00_0000);
        assert_eq!(qemu.windows[1].base, 0x0a00_1000);
        assert_eq!(qemu.bindings[1].line, 62);
        assert_eq!(qemu.args[8..], 0x0a00_1c00u64.to_le_bytes());
        assert_eq!(qemu.quiesce[1].offset, 0xc70);
    }

    #[test]
    fn the_names_of_the_start_data_fit_the_giver() {
        static OBJECTS: [Dma; 8] = [Dma {
            name: "o",
            size: PAGE,
            uncached: false,
            duplicate: false,
        }; 8];
        static BUDGETS: [Budget; 4] = {
            let names = ["b0", "b1", "b2", "b3"];
            let mut budgets = [Budget {
                name: "",
                cpu: 0,
                c_ns: 100_000,
                t_ns: 1_000_000,
                low: 1,
            }; 4];
            let mut i = 0;
            while i < 4 {
                budgets[i].name = names[i];
                i += 1;
            }
            budgets
        };
        let objects = &OBJECTS;
        let names = ["o0", "o1", "o2", "o3", "o4", "o5", "o6", "o7"];
        let with = |count: usize, log: bool, budgets: usize| {
            let dma: Vec<Dma> = (0..count)
                .map(|i| Dma {
                    name: names[i],
                    ..objects[i]
                })
                .collect();
            check_one(Record {
                dma: Box::leak(dma.into_boxed_slice()),
                budgets: &BUDGETS[..budgets],
                free: 0,
                console: true,
                log,
                trusted: true,
                ..service("driver", 40, 40)
            })
        };
        let record = |count, log| Record {
            dma: &objects[..count],
            console: true,
            log,
            ..service("driver", 40, 40)
        };
        assert_eq!(start_data_names(&record(7, false)), 8, "console and 7");
        // The room is START_DATA_MAX (12): `console`, the DMA objects and the
        // budgets share it.
        assert!(with(7, false, 0).is_ok());
        assert!(with(6, false, 1).is_ok());
        assert!(with(5, true, 1).is_ok());
        assert!(with(7, true, 0).is_ok());
        assert!(with(6, false, 2).is_ok());
        assert!(with(5, true, 3).is_ok());
        assert!(with(7, true, 3).is_ok());
        let over = |count| {
            Err(TableError::StartNames {
                record: "driver",
                count,
            })
        };
        assert_eq!(with(7, true, 4), over(13));
        assert_eq!(with(8, false, 4), over(13));
        assert_eq!(with(8, true, 3), over(13));
    }

    #[test]
    fn pin_holders_take_a_name_of_the_start_data_each() {
        let record = |pin_holders| Record {
            pin_holders,
            ..service("driver", 40, 40)
        };
        assert_eq!(
            start_data_names(&record(4)),
            start_data_names(&record(0)) + 4
        );
        assert!(check(&[record(4)]).is_ok());
        assert_eq!(
            check(&[record(5)]).map(drop),
            Err(TableError::PinHolders {
                record: "driver",
                count: 5
            })
        );
    }

    #[test]
    fn the_images_of_two_network_devices_pass_the_table_check() {
        let shell = order_of(net::NET_VZ2_TABLE);
        assert_eq!(shell.len(), 10);
        assert_eq!(shell[8], NET_SERVICE);
        assert_eq!(
            order_of(net::NET_PROBE_TWO_TABLE),
            ["rng", "ramfs", "entropy", "net", "net-probe"]
        );
        // The shell's image of QEMU with both devices: the shell's order,
        // the service with the objects of the second device.
        assert_eq!(order_of(net::NET_TWO_TABLE), order_of(net::NET_TABLE));
        assert_eq!(net::NET_TWO_TABLE[9].dma.len(), 7);
    }

    /// The command word of a PCI function.
    const COMMAND_WORD: u64 = 4;

    #[test]
    fn the_network_image_of_vz_passes_the_table_check() {
        assert_eq!(
            order_of(net::NET_VZ_TABLE),
            [
                "uart",
                "tty",
                "rng",
                "clock",
                "pipe",
                "ramfs",
                "posix",
                "entropy",
                "net",
                "busybox-probe"
            ]
        );
    }

    /// The image of the measurement of stage P7 is the network image of VZ
    /// with the launcher of the shell on all four CPUs; the network service
    /// stays on the boot CPU and the services on the CPUs of the services.
    /// The log driver's first thread asks for CPU 1 only when its mask has
    /// it: the image `cpu0` keeps every program but the process service on
    /// CPU 0 and must start on two CPUs or more.
    #[test]
    fn the_first_cpu_of_the_log_driver_is_in_its_mask() {
        assert_eq!(first_cpu(true, GENERAL_CPUS), 2);
        assert_eq!(first_cpu(true, BENCH_CPUS), 2);
        assert_eq!(first_cpu(false, NETD_CPUS), 0);
        assert_eq!(first_cpu(true, 0b1100), 0);
        assert_eq!(first_cpu(false, GENERAL_CPUS), 0);
        for r in bench::BENCH_CPU0_VZ_TABLE {
            let (mask, _) = on_cpus(r.cpus, 0b1111);
            let cpu = first_cpu(r.log, mask);
            assert!(cpu == 0 || mask & (1 << (cpu - 1)) != 0, "{}", r.name);
        }
        assert!(
            bench::BENCH_CPU0_VZ_TABLE
                .iter()
                .any(|r| r.log && first_cpu(r.log, r.cpus) == 0)
        );
    }

    // The images of the time stamps give the network service one more resource.
    #[cfg(not(feature = "bench-stamps"))]
    #[test]
    fn the_bench_image_differs_from_the_network_image_of_vz_in_the_launcher_alone() {
        assert_eq!(order_of(bench::BENCH_VZ_TABLE), order_of(net::NET_VZ_TABLE));
        assert_eq!(BENCH_CPUS, 0b1111);
        assert_eq!(bench::BENCH_LAUNCHER.name, net::NET_LAUNCHER.name);
        assert_eq!(
            bench::BENCH_VZ_TABLE
                .iter()
                .filter(|r| r.cpus == BENCH_CPUS)
                .count(),
            2,
            "the launcher and the network service"
        );
        for (bench, net) in bench::BENCH_VZ_TABLE.iter().zip(net::NET_VZ_TABLE) {
            if bench.name == bench::BENCH_LAUNCHER.name {
                assert_eq!(bench.cpus, BENCH_CPUS);
                assert_eq!(
                    Record {
                        cpus: net.cpus,
                        ..*bench
                    },
                    *net
                );
            } else if bench.name == NET_SERVICE {
                // A stack instance on each CPU.
                assert_eq!(bench.cpus, BENCH_CPUS);
                assert_eq!(
                    Record {
                        cpus: net.cpus,
                        ..*bench
                    },
                    *net
                );
            } else {
                assert_eq!(bench, net, "{}", bench.name);
            }
        }
        let netd = bench::BENCH_VZ_TABLE
            .iter()
            .find(|r| r.name == NET_SERVICE)
            .unwrap();
        assert_eq!(netd.cpus, BENCH_CPUS);
    }

    /// The pinned variant of the image of the measurement differs from it in
    /// the launcher's mask alone: CPUs 1 to 3.
    #[test]
    fn the_pinned_bench_image_differs_from_the_bench_image_in_the_launcher_mask_alone() {
        assert_eq!(BENCH_PINNED_CPUS, 0b1110);
        assert_eq!(
            order_of(bench::BENCH_PINNED_VZ_TABLE),
            order_of(bench::BENCH_VZ_TABLE)
        );
        for (pinned, plain) in bench::BENCH_PINNED_VZ_TABLE
            .iter()
            .zip(bench::BENCH_VZ_TABLE)
        {
            if pinned.name == bench::BENCH_LAUNCHER.name {
                assert_eq!(pinned.cpus, BENCH_PINNED_CPUS);
                assert_eq!(
                    Record {
                        cpus: plain.cpus,
                        ..*pinned
                    },
                    *plain
                );
            } else {
                assert_eq!(pinned, plain, "{}", pinned.name);
            }
        }
    }

    /// The pinned variant of the image of F1s differs from the image of F1s
    /// in the launcher's mask alone, CPUs 1 to 3; the network service and the
    /// switch stay on CPU 0.
    #[test]
    fn the_pinned_f1s_image_differs_from_the_f1s_image_in_the_launcher_mask_alone() {
        assert_eq!(
            order_of(bench::BENCH_FAST_SWITCH_PINNED_VZ_TABLE),
            order_of(bench::BENCH_FAST_SWITCH_VZ_TABLE)
        );
        for (pinned, plain) in bench::BENCH_FAST_SWITCH_PINNED_VZ_TABLE
            .iter()
            .zip(bench::BENCH_FAST_SWITCH_VZ_TABLE)
        {
            if pinned.name == bench::BENCH_LAUNCHER.name {
                assert_eq!(pinned.cpus, BENCH_PINNED_CPUS);
                assert_eq!(pinned.cpus & 1, 0, "no CPU 0 for the workers");
                assert_eq!(
                    Record {
                        cpus: plain.cpus,
                        ..*pinned
                    },
                    *plain
                );
            } else {
                assert_eq!(pinned, plain, "{}", pinned.name);
            }
        }
        let netd = bench::BENCH_FAST_SWITCH_PINNED_VZ_TABLE
            .iter()
            .find(|r| r.name == NET_SERVICE)
            .unwrap();
        assert_eq!(
            netd.cpus, BENCH_CPUS,
            "an instance on every CPU of the image"
        );
    }

    /// The table of the image with every program on CPU 0 differs from the
    /// image of the measurement in the masks alone: all on the boot CPU but
    /// the process service, which keeps every CPU to place its processes.
    #[test]
    fn the_cpu0_bench_image_puts_every_program_but_the_process_service_on_cpu_0() {
        assert_eq!(
            order_of(bench::BENCH_CPU0_VZ_TABLE),
            order_of(bench::BENCH_VZ_TABLE)
        );
        for (one, plain) in bench::BENCH_CPU0_VZ_TABLE.iter().zip(bench::BENCH_VZ_TABLE) {
            let cpus = if plain.cpus == ALL_CPUS {
                ALL_CPUS
            } else {
                0b0001
            };
            assert_eq!(*one, Record { cpus, ..*plain }, "{}", one.name);
        }
    }

    /// The Open POSIX tests on the layered root have the quota they have on the RAM root and the
    /// pages of the layer client beside it (`proto_fs::names::CLIENT_PAGES`), in the runner, which
    /// its tests inherit, and in the pool of the process service for their 32 places.
    #[test]
    fn the_layered_open_posix_tables_add_the_pages_of_the_layer_client() {
        let quota =
            |table: &[Record], name: &str| table.iter().find(|r| r.name == name).unwrap().quota;
        let client = proto_fs::names::CLIENT_PAGES * PAGE;
        assert!(client > 0);
        for (plain, layered) in [
            (ramfs::OS_TEST_TABLE, ramfs::OS_TEST_LAYER_TABLE),
            (ramfs::OS_TEST_DATA_TABLE, ramfs::OS_TEST_LAYER_TABLE),
        ] {
            assert_eq!(
                quota(layered, "os-test-run"),
                quota(plain, "os-test-run") + client
            );
            assert_eq!(quota(layered, "posix"), quota(plain, "posix") + 32 * client);
        }
    }

    /// The grants of quota in the tables (spec 2, 3.12.2, K5): every line
    /// is read, the init record it is `under` is the only one of its
    /// program in the same table, and the pool of the process service holds
    /// the pages of all the places.
    #[test]
    fn the_grants_of_the_tables_are_read_name_a_record_and_fit_the_pool() {
        let tables: [(&[Record], &[Record]); 6] = [
            (fstack::FAST_SCALE_TABLE, fstack::FAST_NGINX_TABLE),
            (fstack::FAST_SCALE_VZ_TABLE, fstack::FAST_NGINX_VZ_TABLE),
            (ramfs::POSIX_MAP_BIG_TABLE, ramfs::POSIX_PROCS_TABLE),
            (ramfs::POSIX_STEPS_TABLE, ramfs::POSIX_STEPS_TABLE),
            (aws::TABLE, aws::TABLE),
            (aws::QEMU_TABLE, aws::QEMU_TABLE),
        ];
        for (n, (table, plain)) in tables.into_iter().enumerate() {
            let service = table
                .iter()
                .find(|r| r.args.starts_with(b"grant "))
                .expect("the process service carries the grants");
            assert_eq!(service.program, "posix-process-service");
            let grants = proto_init::Grants::parse(service.args).expect("the lines are read");
            assert!(proto_init::OWN_ARGS_MAX >= service.args.len());
            assert!(grants.len > 0);
            for line in grants.lines() {
                let under = core::str::from_utf8(line.under()).unwrap();
                assert_eq!(
                    table.iter().filter(|r| r.program == under).count(),
                    1,
                    "{under} is not the program of exactly one record of the table"
                );
            }
            let pool = service.quota;
            if n < 3 {
                let base = plain.iter().find(|r| r.program == service.program).unwrap();
                assert_eq!(
                    pool,
                    base.quota + grants.pages_total() * PAGE,
                    "the pool holds the places of the grants and no more"
                );
            }
            assert!(
                pool >= grants.pages_total() * PAGE + 384 * PAGE,
                "the pool holds the places of the grants and the reserve of the service"
            );
        }
    }

    /// The image of the row F1 is the image of nginx on the stack on VZ with
    /// the launcher of the shell on all four CPUs and nothing else changed.
    // The images of the time stamps give the network service one more resource.
    #[cfg(not(feature = "bench-stamps"))]
    #[test]
    fn the_fast_bench_image_differs_from_the_image_of_nginx_on_vz_in_the_launcher_alone() {
        assert_eq!(
            order_of(bench::BENCH_FAST_VZ_TABLE),
            order_of(fstack::FAST_NGINX_VZ_TABLE)
        );
        assert_eq!(
            bench::BENCH_FAST_VZ_TABLE
                .iter()
                .filter(|r| r.cpus == BENCH_CPUS)
                .count(),
            2,
            "the launcher and the network service"
        );
        for (bench, fast) in bench::BENCH_FAST_VZ_TABLE
            .iter()
            .zip(fstack::FAST_NGINX_VZ_TABLE)
        {
            // The launcher and the network service (an instance on each CPU) have the four.
            if bench.name == net::NET_LAUNCHER.name || bench.name == NET_SERVICE {
                assert_eq!(bench.cpus, BENCH_CPUS);
                assert_eq!(
                    Record {
                        cpus: fast.cpus,
                        ..*bench
                    },
                    *fast
                );
            } else {
                assert_eq!(bench, fast, "{}", bench.name);
            }
        }
        let netd = bench::BENCH_FAST_VZ_TABLE
            .iter()
            .find(|r| r.name == NET_SERVICE)
            .unwrap();
        assert_eq!(netd.cpus, BENCH_CPUS);
    }

    /// The network service runs a stack instance on each CPU of its mask: CPUs 0 and 1 in every
    /// image but the bench ones; the bench images (and only they) give it all four.
    #[test]
    fn the_network_service_stands_on_the_cpus_of_the_services_outside_the_bench_images() {
        assert_eq!(NETD_CPUS, 0b0011);
        for table in all_tables() {
            for r in table.iter().filter(|r| r.name == NET_SERVICE) {
                assert!(
                    r.cpus & !NETD_CPUS == 0 || r.cpus == BENCH_CPUS,
                    "{}",
                    r.name
                );
            }
        }
        for table in [
            bench::BENCH_VZ_TABLE,
            bench::BENCH_PINNED_VZ_TABLE,
            bench::BENCH_FAST_VZ_TABLE,
            bench::BENCH_FAST_SWITCH_VZ_TABLE,
            bench::BENCH_FAST_SWITCH_PINNED_VZ_TABLE,
        ] {
            let netd = table.iter().find(|r| r.name == NET_SERVICE).unwrap();
            assert_eq!(netd.cpus, BENCH_CPUS);
        }
        // The image with every program on CPU 0 keeps its one instance.
        let netd = bench::BENCH_CPU0_VZ_TABLE
            .iter()
            .find(|r| r.name == NET_SERVICE)
            .unwrap();
        assert_eq!(netd.cpus, 0b0001);
    }

    /// No other table names `BENCH_CPUS`: not by the constant (a scan of the
    /// sources of `table/`), and not by the value (every record of every
    /// other table stands on a mask of the SMP decision or on a mask of a
    /// test image's own, which is none of the four CPUs).
    #[test]
    fn only_the_bench_table_stands_on_the_bench_cpus() {
        let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/table");
        let mut users = Vec::new();
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if std::fs::read_to_string(&path)
                .unwrap()
                .contains("BENCH_CPUS")
            {
                users.push(path.file_name().unwrap().to_string_lossy().into_owned());
            }
        }
        assert_eq!(users, ["bench.rs"]);
        for table in all_tables() {
            for r in table {
                assert_ne!(r.cpus, BENCH_CPUS, "{}", r.name);
            }
        }
    }

    /// A record that connects to the entropy service has one in its image,
    /// the service of the table's own name, that gets the page of the boot
    /// seed (`start_data_names`); one that connects to no driver (`rng`)
    /// lives on that seed alone, and only the images that are meant to
    /// (EC2's, the probe of the boot seed) have it so. The network service
    /// takes its key from it, so a network service has the entropy
    /// service in its image, and a POSIX process that asks for it too.
    #[test]
    fn a_client_of_the_entropy_service_has_it_and_only_three_images_go_without_a_driver() {
        let mut seed_only = 0;
        let tables = all_tables().into_iter().chain([entropy::SEED_TABLE]);
        for table in tables {
            let wants = table.iter().any(|r| r.connects.contains(&ENTROPY_SERVICE));
            let service = table.iter().find(|r| r.name == ENTROPY_SERVICE);
            if wants {
                let service =
                    service.expect("a client of the entropy service, and none in the image");
                assert_eq!(
                    start_data_names(service),
                    3,
                    "console, the seed page and the budget"
                );
                if !service.connects.contains(&"rng") {
                    seed_only += 1;
                }
            }
            // The network service of any image takes its key from the service.
            if table.iter().any(|r| r.name == NET_SERVICE) {
                assert!(
                    table
                        .iter()
                        .find(|r| r.name == NET_SERVICE)
                        .is_some_and(|r| r.connects.contains(&ENTROPY_SERVICE)),
                    "a network service without a key"
                );
            }
        }
        // The Raspberry Pi 5's image is the shell's; a table of a radio probe has no client of
        // the entropy service.
        let pi5 = usize::from(!pi5::RADIO_PROBE_TABLE);
        assert_eq!(
            seed_only,
            3 + pi5,
            "EC2's image, the probe of the seed, the Raspberry Pi 5's image and its radio's"
        );
    }

    #[test]
    fn the_network_service_is_given_the_boot_profile_and_the_probe_is_not() {
        assert!(BOOT_PROFILE_CLIENTS.contains(&net::NETD.name));
        assert!(BOOT_PROFILE_CLIENTS.contains(&"ramfs-probe"));
        assert!(!BOOT_PROFILE_CLIENTS.contains(&net::PROBE.name));
        let ram = net::NET_PROBE_TABLE
            .iter()
            .find(|r| r.name == RAM_SERVICE)
            .unwrap();
        assert!(net::NETD.connects.contains(&ram.name));
    }

    /// Only the image with the network service gives its launcher (and so
    /// the shell) a session with it, and its process service has the pool
    /// for the children of `httpd`: ten more quotas of a command than the
    /// shell's image.
    #[test]
    fn the_network_session_goes_to_the_launcher_of_the_network_image_alone() {
        let has = |table: &[Record]| table.iter().any(|r| r.connects.contains(&NET_SERVICE));
        assert!(has(net::NET_TABLE));
        // The base image has the network service too, with the screen.
        assert!(has(base::BASE_TABLE));
        let launcher = net::NET_TABLE
            .iter()
            .find(|r| r.program == "ash-launcher")
            .unwrap();
        assert!(launcher.connects.contains(&NET_SERVICE));
        assert!(
            !ramfs::BUSYBOX_DIALOG_TABLE
                .iter()
                .any(|r| r.connects.contains(&NET_SERVICE))
        );
        for table in [
            ramfs::TABLE,
            ramfs::BUSYBOX_TABLE,
            ramfs::POSIX_ABI_TABLE,
            ramfs::POSIX_SOCK_TABLE,
            ramfs::POSIX_POLL_TABLE,
            ramfs::POSIX_PROCS_TABLE,
            doom::TABLE,
            normal::TABLE,
        ] {
            assert!(!has(table));
        }
        let plain = ramfs::BUSYBOX_DIALOG_TABLE[2];
        let process = net::NET_TABLE[2];
        assert_eq!(process.program, plain.program);
        // Sixteen quotas of a command and the two that stay for user 0 (#719).
        assert_eq!(process.quota - plain.quota, 18 * net::NET_COMMAND_QUOTA);
        assert_eq!(launcher.quota, net::NET_COMMAND_QUOTA);
    }

    #[test]
    fn fifo_broker_authority_is_limited_to_the_ram_service() {
        let ram = ramfs::POSIX_PROCS_TABLE[0];
        assert!(fifo_broker_grant(&ram, PIPE_SERVICE.as_bytes()));
        assert!(!fifo_broker_grant(&ram, RAM_SERVICE.as_bytes()));
        for record in ramfs::POSIX_PROCS_TABLE.iter().skip(1) {
            assert!(!fifo_broker_grant(record, PIPE_SERVICE.as_bytes()));
        }
        let counterfeit = Record {
            kind: Kind::Client,
            ..ram
        };
        assert!(!fifo_broker_grant(&counterfeit, PIPE_SERVICE.as_bytes()));
        assert_eq!(proto_pipe::RAM_BROKER & proto_pipe::OWN, 0);
    }

    #[test]
    fn ram_time_profiles_require_clock_before_ram_and_process() {
        assert_eq!(ramfs::TABLE[0].args, proto_fs::RAM_TIME_LEGACY);
        assert!(ramfs::TABLE[0].connects.is_empty());
        for table in [
            ramfs::BUSYBOX_TABLE,
            ramfs::BUSYBOX_DIALOG_TABLE,
            doom::TABLE,
            base::BASE_TABLE,
            ramfs::POSIX_TTY_TABLE,
            ramfs::POSIX_DIALOG_TABLE,
            ramfs::POSIX_FILES_TABLE,
            ramfs::POSIX_ABI_TABLE,
            ramfs::RELIBC_TABLE,
            ramfs::POSIX_PROCS_TABLE,
            ramfs::POSIX_STEPS_TABLE,
            ramfs::OS_TEST_TABLE,
            ramfs::RELIBC_THREADS_TABLE,
            ramfs::CXX_PROBE_TABLE,
            ramfs::RTBENCH_POSIX_TABLE,
            ramfs::POSIX_RANDOM_TABLE,
            ramfs::POSIX_RANDOM_RESTART_TABLE,
            ramfs::POSIX_DISPLAY_TABLE,
            ramfs::DATA_POSIX_TABLE,
            ramfs::DISPLAY_TABLE,
            ramfs::LOADER_CHANNELS_TABLE,
            ramfs::POSIX_POLL_TABLE,
            ramfs::POSIX_SOCK_TABLE,
            ramfs::POSIX_IPC_TABLE,
            ramfs::POSIX_PTY_TABLE,
            vz::POSIX_ABI_TABLE,
            vz::POSIX_NATIVE_TABLE,
            vz::BUSYBOX_DIALOG_TABLE,
            vz::POSIX_TTY_TABLE,
            vz::POSIX_DIALOG_TABLE,
            vz::RTBENCH_POSIX_TABLE,
        ] {
            check(table).unwrap();
            let ram = table.iter().find(|r| r.name == "ramfs").unwrap();
            let clock = table.iter().find(|r| r.name == "clock").unwrap();
            // The time mode, and for one probe table the mount of the data volume after it.
            assert!(ram.args.starts_with(proto_fs::RAM_TIME_CLOCKED));
            assert!(ram.args == proto_fs::RAM_TIME_CLOCKED || ram.args.ends_with(b" mount=data"));
            let has_pipe = table.iter().any(|r| r.name == PIPE_SERVICE);
            assert_eq!(
                ram.connects,
                if has_pipe {
                    &["clock", "pipe"][..]
                } else {
                    &["clock"][..]
                }
            );
            if has_pipe {
                assert!(fifo_broker_grant(ram, PIPE_SERVICE.as_bytes()));
            }
            assert!(clock.connects.is_empty());
            let order = order_of(table);
            let position = |name| order.iter().position(|n| *n == name).unwrap();
            assert!(position("clock") < position("ramfs"));
            if has_pipe {
                assert!(position("pipe") < position("ramfs"));
            }
            assert!(position("ramfs") < position("posix"));
        }
        let bad: Vec<_> = ramfs::POSIX_FILES_TABLE
            .iter()
            .map(|r| {
                if r.name == "clock" {
                    Record {
                        connects: &["clock"],
                        ..*r
                    }
                } else {
                    *r
                }
            })
            .collect();
        assert!(check(&bad).is_err());
    }

    /// The tables of the images (spec 15.2): the one that ships and the
    /// test table pass, in the order of their dependencies; the two bad
    /// tables are refused with the reasons xtask looks for in their runs.
    #[test]
    fn the_tables_of_the_images_pass_or_are_refused() {
        assert_eq!(
            order_of(ramfs::LOADER_CHANNELS_TABLE),
            [
                "uart",
                "tty",
                "rng",
                "clock",
                "pipe",
                "ramfs",
                "posix",
                "entropy",
                "posix-procs"
            ]
        );
        assert_eq!(order_of(normal::TABLE), ["uart", "shell"]);
        assert_eq!(
            order_of(fstack::FSTACK_TABLE),
            order_of(ramfs::BUSYBOX_DIALOG_TABLE)
        );
        assert_eq!(
            order_of(fstack::FSTACK_DEVICE_TABLE),
            order_of(net::NET_TWO_TABLE)
        );
        assert_eq!(
            order_of(fstack::FAST_NGINX_TABLE),
            order_of(net::NET_TWO_TABLE)
        );
        assert_eq!(
            order_of(fstack::FAST_NGINX_VZ_TABLE),
            order_of(net::NET_VZ2_TABLE)
        );
        assert_eq!(
            order_of(fstack::FAST_SCALE_TABLE),
            order_of(fstack::FAST_NGINX_TABLE)
        );
        assert_eq!(
            order_of(fstack::FAST_SCALE_VZ_TABLE),
            order_of(fstack::FAST_NGINX_VZ_TABLE)
        );
        for (switch, one) in [
            (fstack::FAST_SWITCH_TABLE, net::NET_TABLE),
            (fstack::FAST_SWITCH_SCALE_TABLE, net::NET_TABLE),
            (fstack::FAST_SWITCH_VZ_TABLE, net::NET_VZ_TABLE),
            (fstack::FAST_SWITCH_SCALE_VZ_TABLE, net::NET_VZ_TABLE),
        ] {
            assert_eq!(order_of(switch), order_of(one));
        }
        assert_eq!(
            order_of(ramfs::POSIX_MAP_BIG_TABLE),
            order_of(ramfs::POSIX_PROCS_TABLE)
        );
        assert_eq!(order_of(vz::TABLE), ["uart", "shell"]);
        assert_eq!(
            order_of(vz::POSIX_ABI_TABLE),
            [
                "uart",
                "long",
                "rng",
                "clock",
                "ramfs",
                "posix",
                "clock-peer",
                "entropy",
                "posix-abi-probe",
                "posix-sender"
            ]
        );
        for table in [vz::POSIX_TTY_TABLE, ramfs::POSIX_TTY_TABLE] {
            assert_eq!(
                order_of(table),
                [
                    "uart",
                    "tty",
                    "rng",
                    "clock",
                    "pipe",
                    "ramfs",
                    "posix",
                    "entropy",
                    "posix-tty"
                ]
            );
        }
        for table in [ramfs::TTY_TABLE, vz::TTY_TABLE, ramfs::TTY_STEPS_TABLE] {
            assert_eq!(order_of(table), ["uart", "tty", "tty-probe"]);
        }
        assert_eq!(
            order_of(vz::BUSYBOX_DIALOG_TABLE),
            [
                "uart",
                "tty",
                "rng",
                "clock",
                "pipe",
                "ramfs",
                "posix",
                "entropy",
                "busybox-probe"
            ]
        );
        assert_eq!(
            order_of(ramfs::BUSYBOX_DIALOG_TABLE),
            [
                "uart",
                "tty",
                "rng",
                "clock",
                "pipe",
                "ramfs",
                "posix",
                "entropy",
                "busybox-probe"
            ]
        );
        assert_eq!(
            order_of(ramfs::OS_TEST_TABLE),
            [
                "uart",
                "tty",
                "rng",
                "clock",
                "pipe",
                "ramfs",
                "posix",
                "entropy",
                "os-test-run"
            ]
        );
        assert_eq!(order_of(vz::RTBENCH_TABLE), ["uart", "rtbench"]);
        assert_eq!(
            order_of(ramfs::RELIBC_TABLE),
            [
                "rng",
                "clock",
                "ramfs",
                "posix",
                "entropy",
                "relibc-hello",
                "relibc-abort",
                "relibc-assert",
                "relibc-panic"
            ]
        );
        assert_eq!(
            order_of(ramfs::RELIBC_THREADS_TABLE),
            [
                "rng",
                "clock",
                "ramfs",
                "posix",
                "entropy",
                "relibc-threads"
            ]
        );
        assert_eq!(
            order_of(ramfs::POSIX_PROCS_TABLE),
            [
                "rng",
                "clock",
                "pipe",
                "ramfs",
                "posix",
                "entropy",
                "posix-procs"
            ]
        );
        for table in [ramfs::RTBENCH_POSIX_TABLE, vz::RTBENCH_POSIX_TABLE] {
            assert_eq!(
                order_of(table),
                [
                    "uart",
                    "tty",
                    "rng",
                    "clock",
                    "pipe",
                    "ramfs",
                    "posix",
                    "bench-uart",
                    "rtbench-load",
                    "entropy",
                    "rtbench-posix"
                ]
            );
        }
        assert_eq!(
            order_of(test::TABLE),
            [
                "sink", "echo", "slow", "device", "hog", "crash", "oneshot", "silent", "mute",
                "checker", "private"
            ]
        );
        assert_eq!(
            order_of(entropy::TABLE),
            ["rng", "entropy", "entropy-probe", "entropy-probe-b"]
        );
        assert_eq!(
            order_of(entropy::VZ_TABLE),
            ["uart", "rng", "entropy", "entropy-probe", "entropy-probe-b"]
        );
        assert_eq!(order_of(gpu::TABLE), ["gpu", "gpu-probe", "gpu-probe-b"]);
        assert_eq!(
            order_of(comp::TABLE),
            [
                "display",
                "gpu",
                "comp-probe",
                "comp-probe-b",
                "comp-probe-c",
                "comp-probe-s"
            ]
        );
        assert_eq!(
            order_of(focus::TABLE),
            [
                "pointer",
                "display",
                "gpu",
                "focus-a",
                "focus-b",
                "focus-wm",
                "focus-inject",
                "focus-many"
            ]
        );
        assert_eq!(
            order_of(focus::WM_TABLE),
            [
                "input",
                "display",
                "gpu",
                "wm",
                "wm-new",
                "wm-old",
                "wm-inject"
            ]
        );
        assert_eq!(
            order_of(focus::TOP_TABLE),
            ["display", "gpu", "top-client", "top-wm"]
        );
        assert_eq!(
            order_of(net::NET_PROBE_TABLE),
            ["rng", "ramfs", "entropy", "net", "net-probe"]
        );
        let shell = order_of(net::NET_TABLE);
        assert!(shell.contains(&NET_SERVICE));
        assert_eq!(
            order_of(input::TABLE),
            ["input", "gpu", "input-probe", "input-probe-x"]
        );
        // The services whose loops start late come after `late`, which they wait for.
        assert_eq!(
            order_of(late::TABLE),
            [
                "late",
                "early-connect",
                "early-work",
                "ghost",
                "hold",
                "window"
            ]
        );
        assert_eq!(
            refused(cycle::TABLE),
            "the connections make a cycle: a -> b -> a"
        );
        assert_eq!(
            refused(ceiling::TABLE),
            "low at priority 40 is below the ceiling 50 of its client high"
        );
    }

    /// The compositor's marks are the protocol's, and only the clients the
    /// table names get them, by the name of the compositor.
    #[test]
    fn the_compositor_marks_go_to_the_manager_and_the_injector_only() {
        assert_eq!(COMP_MANAGER_MARK, proto_comp::MANAGER_MARK);
        assert_eq!(COMP_INPUT_MARK, proto_comp::INPUT_MARK);
        assert_eq!(COMP_SCENE_MARK, proto_comp::SCENE_MARK);
        let named = |name: &str| focus::TABLE.iter().find(|r| r.name == name).unwrap();
        assert_eq!(
            comp_mark(named("focus-wm"), b"gpu"),
            Some(COMP_MANAGER_MARK)
        );
        assert_eq!(
            comp_mark(named("focus-inject"), b"gpu"),
            Some(COMP_INPUT_MARK)
        );
        assert_eq!(comp_mark(named("focus-a"), b"gpu"), None);
        // The window manager's image: the program `wm` is the manager there,
        // and its injector the only input session.
        let wm = |name: &str| focus::WM_TABLE.iter().find(|r| r.name == name).unwrap();
        assert_eq!(comp_mark(wm("wm"), b"gpu"), Some(COMP_MANAGER_MARK));
        assert_eq!(comp_mark(wm("wm-inject"), b"gpu"), Some(COMP_INPUT_MARK));
        // The top-window image: the manager of its probe has the manager's mark and
        // its client none.
        let top = |name: &str| focus::TOP_TABLE.iter().find(|r| r.name == name).unwrap();
        assert_eq!(comp_mark(top("top-wm"), b"gpu"), Some(COMP_MANAGER_MARK));
        assert_eq!(comp_mark(top("top-client"), b"gpu"), None);
        // The LVGL demo's image: the injector alone has the input session.
        let lvgl = |name: &str| lvgl::TABLE.iter().find(|r| r.name == name).unwrap();
        assert_eq!(
            comp_mark(lvgl("lvgl-inject"), b"gpu"),
            Some(COMP_INPUT_MARK)
        );
        assert_eq!(comp_mark(lvgl("lvgl-inject"), b"clock"), None);
        // The image of the frame-time measurements: the conductor alone has the
        // input session; the paced client and the client of the first revision
        // have ordinary ones.
        let frame = |name: &str| frame::TABLE.iter().find(|r| r.name == name).unwrap();
        assert_eq!(
            comp_mark(frame("frame-load"), b"gpu"),
            Some(COMP_INPUT_MARK)
        );
        assert_eq!(comp_mark(frame("frame-draw"), b"gpu"), None);
        assert_eq!(comp_mark(frame("frame-legacy"), b"gpu"), None);
        assert_eq!(comp_mark(lvgl("gpu"), b"gpu"), None);
        assert_eq!(comp_mark(wm("wm-new"), b"gpu"), None);
        assert_eq!(comp_mark(wm("wm-old"), b"gpu"), None);
        assert_eq!(comp_mark(named("focus-wm"), b"clock"), None);
        // The marks are bits no label of init's count reaches, and apart from
        // the compositor's own.
        for mark in [COMP_MANAGER_MARK, COMP_INPUT_MARK, COMP_SCENE_MARK] {
            assert_eq!(
                mark & (1 << 63 | 1 << 62 | 1 << 61 | 1 << 58 | 1 << 57 | 1 << 56 | 1 << 55),
                0
            );
        }
        assert_eq!(COMP_MANAGER_MARK & COMP_INPUT_MARK, 0);
        assert_eq!(COMP_SCENE_MARK & (COMP_MANAGER_MARK | COMP_INPUT_MARK), 0);
    }

    /// The terminal service's mark goes to the screen's service alone, and to its session with
    /// that service alone.
    #[test]
    fn the_screen_mark_goes_to_the_screen_alone() {
        let screen = &screen::SCREEN;
        assert_eq!(screen_mark(screen, b"tty"), Some(proto_tty::SCREEN));
        assert_eq!(screen_mark(screen, b"uart"), None);
        for table in ALL_TABLES {
            for record in table.iter().filter(|r| r.name != "screen") {
                assert_eq!(screen_mark(record, b"tty"), None, "{}", record.name);
            }
        }
    }

    /// The scene's mark goes to the records `COMP_SCENES` names, by the name of
    /// the compositor, and to no other, a record of POSIX included (the scene
    /// holder may be a process of POSIX); a record of POSIX that no table names
    /// has no mark whatever it is called.
    #[test]
    fn the_scene_mark_goes_to_the_named_holders_only_posix_ones_too() {
        let scene = comp::TABLE
            .iter()
            .find(|r| r.name == "comp-probe-s")
            .expect("the image of the compositor's probe has a scene holder");
        assert_eq!(comp_mark(scene, b"gpu"), Some(COMP_SCENE_MARK));
        assert_eq!(comp_mark(scene, b"clock"), None);
        let posix = |name: &'static str| Record {
            name,
            connects: &["gpu", PROCESS_SERVICE],
            ..*scene
        };
        assert!(posix("p").is_posix());
        assert_eq!(
            comp_mark(&posix("comp-probe-s"), b"gpu"),
            Some(COMP_SCENE_MARK)
        );
        assert_eq!(comp_mark(&posix("posix-app"), b"gpu"), None);
        // The others of the compositor's image have no scene mark.
        for record in comp::TABLE.iter().filter(|r| r.name != "comp-probe-s") {
            assert_ne!(
                comp_mark(record, b"gpu"),
                Some(COMP_SCENE_MARK),
                "{}",
                record.name
            );
        }
        // Every holder the table names is a record of some image.
        for name in COMP_SCENES {
            assert!(
                [comp::TABLE, wfc::TABLE, gles::TABLE]
                    .iter()
                    .any(|t| t.iter().any(|r| r.name == *name)),
                "{name}"
            );
        }
    }

    /// The manager's mark goes to a record of POSIX that `COMP_POSIX_MANAGERS`
    /// names (`desk`) and to no other: a POSIX record called as another manager or
    /// as an injector gets none, and the injectors stay native.
    #[test]
    fn the_manager_mark_goes_to_the_named_posix_manager_only() {
        let desk = desk::TABLE.iter().find(|r| r.name == "desk").unwrap();
        assert_eq!(COMP_POSIX_MANAGERS, ["desk"]);
        assert!(
            COMP_POSIX_MANAGERS
                .iter()
                .all(|n| COMP_MANAGERS.contains(n))
        );
        assert!(desk.is_posix());
        assert_eq!(comp_mark(desk, b"gpu"), Some(COMP_MANAGER_MARK));
        assert_eq!(comp_mark(desk, b"clock"), None);
        let posix = |name: &'static str| Record {
            name,
            connects: &["gpu", PROCESS_SERVICE],
            ..*desk
        };
        assert!(posix("p").is_posix());
        for name in [
            "wm",
            "focus-wm",
            "top-wm",
            "wm-old",
            "posix-app",
            "focus-inject",
            "wm-inject",
            "lvgl-inject",
            "frame-load",
            "desk2",
        ] {
            assert_eq!(comp_mark(&posix(name), b"gpu"), None, "{name}");
        }
        // The names the table gives the manager's mark are all the table's.
        for name in COMP_MANAGERS {
            assert!(
                [focus::TABLE, focus::WM_TABLE, focus::TOP_TABLE, desk::TABLE]
                    .iter()
                    .any(|t| t.iter().any(|r| r.name == *name)),
                "{name}"
            );
        }
    }

    /// A record named `desk` (the one that gets the manager's mark as a process
    /// of POSIX) is in the desk image alone.
    #[test]
    fn a_record_named_desk_is_in_the_desk_image_alone() {
        for table in all_tables() {
            let has = table.iter().any(|r| r.name == "desk");
            assert_eq!(
                has,
                [
                    desk::TABLE,
                    desk::MANY_TABLE,
                    desk::SIXTEEN_TABLE,
                    desk::MANUAL_TABLE,
                ]
                .iter()
                .any(|t| std::ptr::eq(table, *t)),
                "{:?}",
                table.first().map(|r| r.name)
            );
        }
    }

    /// The games image is the shell's dialog with the launcher's quota of
    /// 3 072 pages and a pool of four and a half such quotas, and the
    /// input and display services, which the launcher (and so the shell and
    /// Doom) reaches by a session with the display service.
    #[test]
    fn the_games_table_is_the_dialog_with_the_quota_of_doom() {
        assert!(check(doom::TABLE).is_ok());
        // The compositor of the games image runs on the frame clock (the
        // defaults); the table of the measures has the free run, so that the
        // frames a second of `doom-measure` stay comparable.
        let compositor = doom::TABLE.iter().find(|r| r.name == "gpu").unwrap();
        assert!(compositor.args.is_empty());
        let free = doom::FREE_TABLE.iter().find(|r| r.name == "gpu").unwrap();
        assert_eq!(free.args, comp::FREE_RUN);
        assert!(check(doom::FREE_TABLE).is_ok());
        assert_eq!(doom::FREE_TABLE.len(), doom::TABLE.len());
        for (a, b) in doom::TABLE.iter().zip(doom::FREE_TABLE) {
            assert_eq!(a.name, b.name);
            if a.name != "gpu" {
                assert_eq!(a.args, b.args);
                assert_eq!(a.quota, b.quota);
                assert_eq!(a.connects, b.connects);
            }
        }
        let games = order_of(doom::TABLE);
        let at = |name: &str| games.iter().position(|&n| n == name).unwrap();
        assert!(at("input") < at("display"));
        assert!(at("display") < at("gpu"));
        assert!(at("gpu") < at("busybox-probe"));
        let mut names = games.clone();
        names.retain(|&n| n != "input" && n != "display" && n != "gpu");
        let mut dialog = order_of(ramfs::BUSYBOX_DIALOG_TABLE);
        names.sort_unstable();
        dialog.sort_unstable();
        assert_eq!(names, dialog);
        let launcher = doom::TABLE
            .iter()
            .find(|r| r.program == "ash-launcher")
            .unwrap();
        let posix = doom::TABLE
            .iter()
            .find(|r| r.name == PROCESS_SERVICE)
            .unwrap();
        assert_eq!(launcher.quota, 3072 * PAGE);
        assert!(launcher.connects.contains(&"gpu"));
        // The display service is the only one that names the input service.
        let named: Vec<_> = doom::TABLE
            .iter()
            .filter(|r| r.connects.contains(&"input"))
            .map(|r| r.name)
            .collect();
        assert_eq!(named, ["gpu"]);
        assert_eq!(posix.quota, ramfs::POSIX_ABI_TABLE[1].quota + 13_824 * PAGE);
    }

    /// The base image is the games table with the network service: the
    /// launcher reaches the display and the network services under the
    /// larger quota of a command, the process service has the pool of the
    /// network image, and the services of both tables are in it once, with
    /// the disk and the package service, which the launcher waits for.
    #[test]
    fn the_base_table_is_the_games_table_with_the_network_service() {
        assert!(check(base::BASE_TABLE).is_ok());
        let mut names = order_of(base::BASE_TABLE);
        let at = |names: &[&str], name: &str| names.iter().position(|&n| n == name).unwrap();
        assert!(at(&names, "input") < at(&names, "display"));
        assert!(at(&names, "display") < at(&names, "gpu"));
        assert!(at(&names, NET_SERVICE) < names.len());
        assert!(at(&names, "blk") < at(&names, "pkgd"));
        assert!(at(&names, "ramfs") < at(&names, "pkgd"));
        names.retain(|&n| n != NET_SERVICE && n != "blk" && n != "pkgd");
        let mut games = order_of(doom::TABLE);
        names.sort_unstable();
        games.sort_unstable();
        assert_eq!(names, games);
        let launcher = base::BASE_TABLE
            .iter()
            .find(|r| r.program == "ash-launcher")
            .unwrap();
        assert!(launcher.connects.contains(&"gpu"));
        assert!(launcher.connects.contains(&NET_SERVICE));
        assert_eq!(launcher.quota, net::NET_COMMAND_QUOTA);
        // The launcher gets the package session, and waits 30 s for READY.
        assert!(launcher.connects.contains(&"pkgd"));
        assert_eq!(
            launcher.waits,
            &[Wait {
                service: "pkgd",
                deadline_ms: 30_000
            }]
        );
        assert_eq!(base::PKGD_READY_MS, 30_000);
        let posix = base::BASE_TABLE
            .iter()
            .find(|r| r.name == PROCESS_SERVICE)
            .unwrap();
        // The record carries the least pool; init sizes the real one at boot
        // (`Init::size_pool`). The heaviest command, a reload of nginx (nine
        // processes, 30 440 pages) and the shell (4 096), fits what the
        // minimum leaves of the pool after the service's own pages and the
        // dialog pool.
        assert_eq!(posix.quota, base::POOL_MIN_PAGES * PAGE);
        let commands = posix.quota - ramfs::POSIX_ABI_TABLE[1].quota - ramfs::BUSYBOX_DIALOG_POOL;
        assert!(commands >= (30_440 + 4_096) * PAGE);
        assert_eq!(base::INIT_RESERVE_PAGES, 16_384);
        // The service of the network is the one of the network image, and the
        // disk and package services close the table: 15 of 17 records.
        assert_eq!(base::BASE_TABLE[12].name, net::NETD.name);
        assert_eq!(base::BASE_TABLE.last().unwrap().name, "pkgd");
        assert_eq!(base::BASE_TABLE.len(), 15);
    }

    /// Every POSIX process leaves one level above main for its thread
    /// owner, heap and file workers and sleep timer, and its table passes.
    #[test]
    fn posix_processes_have_a_ceiling_above_main() {
        let tables = [
            ramfs::BUSYBOX_TABLE,
            ramfs::BUSYBOX_DIALOG_TABLE,
            doom::TABLE,
            base::BASE_TABLE,
            ramfs::POSIX_DIALOG_TABLE,
            vz::POSIX_DIALOG_TABLE,
            ramfs::POSIX_ABI_TABLE,
            ramfs::POSIX_PROCS_TABLE,
            ramfs::RELIBC_TABLE,
            ramfs::RELIBC_THREADS_TABLE,
            ramfs::CXX_PROBE_TABLE,
            ramfs::OS_TEST_TABLE,
            ramfs::POSIX_PTY_TABLE,
            vz::POSIX_ABI_TABLE,
            vz::POSIX_NATIVE_TABLE,
            vz::BUSYBOX_DIALOG_TABLE,
            ramfs::RTBENCH_POSIX_TABLE,
            vz::RTBENCH_POSIX_TABLE,
            ramfs::POSIX_RANDOM_TABLE,
            ramfs::POSIX_RANDOM_RESTART_TABLE,
            ramfs::POSIX_DISPLAY_TABLE,
            ramfs::DATA_POSIX_TABLE,
            lvgl::TABLE,
            window::TABLE,
            window::SO_TABLE,
            window::POLL_TABLE,
            desk::TABLE,
            wfc::TABLE,
            wfc::STEPS_TABLE,
            gles::PBUFFER_TABLE,
            gles::WINDOW_TABLE,
            gles::DEQP_TABLE,
            gles::TABLE,
            gles::STEPS_TABLE,
            wfd::TABLE,
            wfd::STEPS_TABLE,
            ramfs::DISPLAY_TABLE,
        ];
        for table in tables {
            assert!(check(table).is_ok());
            let posix = table.iter().filter(|r| {
                [
                    "busybox-probe",
                    "ash-launcher",
                    "posix-probe",
                    "posix-abi-probe",
                    "posix-procs",
                    "relibc-hello",
                    "relibc-threads",
                    "cxx-probe",
                    "gles-cube",
                    "deqp",
                    "os-test-run",
                    "rtbench-posix",
                    "posix-random",
                    "posix-display",
                    "posix-data",
                    "posix-window",
                    "posix-manager",
                    "desk",
                    "wfd-demo",
                    "wfc-demo",
                    "display-run",
                    "posix-pty",
                ]
                .contains(&r.program)
            });
            // One POSIX program; relibc's table runs it four times.
            assert!(posix.clone().count() >= 1);
            for r in posix {
                assert_eq!(r.ceiling, r.priority + 1, "{}", r.name);
            }
        }
        // The probe is the first POSIX process; the clock peer is one
        // without root.
        for table in [ramfs::POSIX_ABI_TABLE, vz::POSIX_ABI_TABLE] {
            let roots: Vec<_> = table.iter().filter(|r| r.root).map(|r| r.name).collect();
            assert_eq!(roots, ["posix-abi-probe"]);
            assert!(table.iter().any(|r| r.name == "clock-peer" && r.is_posix()));
        }
    }

    /// Root goes to one POSIX process at most: a record that does not
    /// connect to the process service, or a second one, is refused.
    #[test]
    fn root_is_for_one_posix_process() {
        const POSIX: &[&str] = &[PROCESS_SERVICE];
        let process = service(PROCESS_SERVICE, 50, 50);
        let root = Record {
            root: true,
            ..client("first", 20, 20, POSIX)
        };
        assert!(check(&[process, root, client("other", 20, 20, POSIX)]).is_ok());
        let second = Record {
            root: true,
            ..client("second", 20, 20, POSIX)
        };
        assert_eq!(
            check(&[process, root, second]),
            Err(TableError::Root { record: "second" })
        );
        let plain = Record {
            root: true,
            ..client("plain", 20, 20, &[])
        };
        assert_eq!(
            check(&[process, plain]),
            Err(TableError::Root { record: "plain" })
        );
        assert_eq!(
            TableError::Root { record: "plain" }.to_string(),
            "plain has root: one POSIX process at most, which connects to posix"
        );
    }

    #[test]
    fn the_probe_of_shares_gives_the_service_a_small_share() {
        let table = ramfs::POSIX_SHARES_TABLE;
        assert!(check(table).is_ok());
        let service = &table[find(table, PROCESS_SERVICE.as_bytes()).unwrap()];
        assert_eq!(service.shares.threads, ramfs::SHARES_PROBE_THREADS);
        assert_eq!(service.shares.timers, POSIX_SHARES.timers);
        assert_eq!(table[4].args, b"posix-procs\0shares-main\0");
    }

    #[test]
    fn shares_add_up_to_what_init_can_give() {
        const MAX_T: u32 = SYSTEM_THREADS - INIT_KEEP_THREADS;
        const MAX_M: u32 = SYSTEM_TIMERS - INIT_KEEP_TIMERS;
        let shared = |name, threads, timers| Record {
            shares: Shares { threads, timers },
            ..service(name, 40, 40)
        };
        // The share of the process service and what is left of the limit.
        assert_eq!(POSIX_SHARES.threads, 768);
        assert!(check(&[shared("a", MAX_T, MAX_M)]).is_ok());
        assert!(
            check(&[
                shared("a", POSIX_SHARES.threads, POSIX_SHARES.timers),
                shared(
                    "b",
                    MAX_T - POSIX_SHARES.threads,
                    MAX_M - POSIX_SHARES.timers
                ),
            ])
            .is_ok()
        );
        let over = |threads, timers| {
            check(Box::leak(Box::new([
                shared("a", POSIX_SHARES.threads, POSIX_SHARES.timers),
                shared("b", threads, timers),
            ])))
        };
        let (rest_t, rest_m) = (MAX_T - POSIX_SHARES.threads, MAX_M - POSIX_SHARES.timers);
        assert!(matches!(
            over(rest_t + 1, 1),
            Err(TableError::Shares { threads, .. }) if threads == u64::from(MAX_T) + 1
        ));
        assert!(matches!(
            over(1, rest_m + 1),
            Err(TableError::Shares { .. })
        ));
        // Both kinds or neither.
        assert!(matches!(over(5, 0), Err(TableError::Shares { .. })));
        assert!(matches!(over(0, 5), Err(TableError::Shares { .. })));
        assert_eq!(
            TableError::Shares {
                threads: 897,
                timers: 3
            }
            .to_string(),
            "the shares add up to 897 thread numbers and 3 timer places: at most 896 and 7168, one of either with the other"
        );
    }

    #[test]
    fn cpu_masks_are_not_empty_and_posix_stays_within_its_service() {
        const POSIX: &[&str] = &[PROCESS_SERVICE];
        let process = Record {
            cpus: ALL_CPUS,
            ..service(PROCESS_SERVICE, 50, 50)
        };
        let at = |cpus| Record {
            cpus,
            ..client("app", 20, 20, POSIX)
        };
        assert!(check(&[process, at(GENERAL_CPUS)]).is_ok());
        assert!(check(&[process, at(ALL_CPUS)]).is_ok());
        assert_eq!(
            check(&[process, at(0)]),
            Err(TableError::Cpus { record: "app" })
        );
        // The process service on the CPUs of the services cannot give its
        // POSIX processes the other CPUs.
        let narrow = Record {
            cpus: GENERAL_CPUS,
            ..process
        };
        assert_eq!(
            check(&[narrow, at(0b1100)]),
            Err(TableError::Cpus { record: "app" })
        );
        assert_eq!(
            check(&[narrow, at(ALL_CPUS)]),
            Err(TableError::Cpus { record: "app" })
        );
        // A record that is no POSIX process may stand anywhere.
        assert!(
            check(&[
                process,
                Record {
                    cpus: 0b1100,
                    ..service("hard", 40, 40)
                }
            ])
            .is_ok()
        );
    }

    #[test]
    fn a_mask_is_cut_to_the_cpus_that_are_up() {
        assert_eq!(on_cpus(GENERAL_CPUS, 0b1111), (0b0011, true));
        assert_eq!(on_cpus(ALL_CPUS, 0b1111), (0b1111, true));
        assert_eq!(on_cpus(GENERAL_CPUS, 0b0001), (0b0001, true));
        // None of its CPUs is up: all that are, and the line says so.
        assert_eq!(on_cpus(0b1100, 0b0011), (0b0011, false));
    }

    /// A confirmation names a word of a window of the record.
    #[test]
    fn a_confirmation_outside_the_windows_of_the_record_is_refused() {
        let good = aws::NET;
        assert!(check_record(&good).is_ok());
        static BAD: [Write; 1] = [Write {
            confirm: Some(Confirm {
                window: "bar",
                offset: 0x4000,
                mask: 8,
                value: 8,
                named: false,
                csts: false,
            }),
            ..aws::NET.quiesce[0]
        }];
        let bad = Record {
            quiesce: &BAD,
            ..aws::NET
        };
        assert!(matches!(
            check_record(&bad),
            Err(TableError::Quiesce { window: "bar", .. })
        ));
    }

    /// A write init makes to stop, start or release a device, or a confirmation or a gate of it,
    /// that names the write-combined window `llq` is refused (kernel decision llq, 2026-12-18):
    /// init maps its windows of writes as device memory and never as write-combined.
    /// No record of the static tables holds a fixed write-combined window: the one `resolve`
    /// makes from a prefetchable BAR and the frame buffer of the device tree are the kinds
    /// there are.
    #[test]
    fn no_static_record_has_a_fixed_write_combined_window() {
        for r in TABLE.iter().chain(aws::TABLE.iter()) {
            assert!(
                r.windows
                    .iter()
                    .all(|w| !w.write_combine || matches!(w.at, At::Bar { .. } | At::Framebuffer)),
                "{}",
                r.name
            );
        }
    }

    #[test]
    fn a_write_that_names_the_write_combined_window_is_refused() {
        assert!(aws::NET.windows.iter().any(|w| w.name == "llq"));
        static ON_LLQ: [Write; 1] = [Write {
            window: "llq",
            offset: 0,
            ..aws::NET.quiesce[0]
        }];
        static GATED: [Write; 1] = [Write {
            only_if: Some(Gate {
                window: "llq",
                offset: 0,
                bits: 32,
                stands: &[],
            }),
            ..aws::NET.quiesce[0]
        }];
        static CONFIRMED: [Write; 1] = [Write {
            confirm: Some(Confirm {
                window: "llq",
                offset: 0,
                mask: 1,
                value: 1,
                named: false,
                csts: false,
            }),
            ..aws::NET.quiesce[0]
        }];
        for quiesce in [&ON_LLQ[..], &GATED[..], &CONFIRMED[..]] {
            let bad = Record {
                quiesce,
                ..aws::NET
            };
            assert!(
                matches!(check_record(&bad), Err(TableError::Quiesce { .. })),
                "{quiesce:?}"
            );
        }
    }

    /// Only the services of ROOT_SERVICES get the mark of a root, each its
    /// own, and every other voucher gets a notary session with no mark of
    /// a root: a service without the mark cannot register a root.
    #[test]
    fn only_the_named_services_get_a_root_mark() {
        use proto_process::{NOTARY, ROOT_MARKS, SET_ID, root_of};
        for &(name, mark) in ROOT_SERVICES {
            assert!(VOUCHERS.contains(&name), "{name} asks for a notary session");
            assert!(ROOT_MARKS.contains(&mark), "{name}");
            assert_eq!(notary_mark(name), NOTARY | mark);
            assert!(root_of(notary_mark(name) | 5).is_some());
        }
        for &name in VOUCHERS {
            let named = ROOT_SERVICES.iter().any(|&(service, _)| service == name);
            let marks = notary_mark(name) & ROOT_MARKS.iter().fold(0, |all, m| all | m);
            assert_eq!(marks != 0, named, "{name}");
            assert_eq!(root_of(notary_mark(name)).is_some(), named, "{name}");
        }
        assert_eq!(notary_mark(RAM_SERVICE), NOTARY | SET_ID);
        assert_eq!(notary_mark("anything-else"), NOTARY);
        // The marks of the services differ.
        for (i, &(_, a)) in ROOT_SERVICES.iter().enumerate() {
            for &(_, b) in &ROOT_SERVICES[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    /// The layer service is a voucher whose notary session carries the mark of its root, a native
    /// client of the data file service and a client of the RAM file service's boot profile, and
    /// no other service gets the mark of its root.
    /// The line of the roots follows the table: a root is listed when the service that registers
    /// it is in the table, so a table with no `layerd` has no layer root and TakeRoot for it
    /// answers ABSENT. The line fits the own arguments of the process service in every table.
    #[test]
    fn the_roots_line_lists_the_services_of_the_table() {
        use proto_process::{ROOT_LAYER, ROOT_PIPES};
        let mut layered = 0;
        for table in all_tables() {
            let mask = roots_mask(table);
            for (service, mark) in ROOT_SERVICES {
                let root = proto_process::root_of(proto_process::NOTARY | mark).unwrap();
                let has = table.iter().any(|record| record.name == *service);
                assert_eq!(mask & (1 << root) != 0, has, "{service}");
            }
            let has_layer = table.iter().any(|record| record.name == LAYER_SERVICE);
            assert_eq!(mask & (1 << ROOT_LAYER) != 0, has_layer);
            layered += usize::from(has_layer);
            assert_eq!(
                mask & (1 << ROOT_PIPES) != 0,
                table.iter().any(|record| record.name == PIPE_SERVICE)
            );
            let mut line = [0; proto_init::ROOTS_LINE_MAX];
            let n = proto_init::write_roots(mask, &mut line);
            assert_eq!(proto_init::roots_mask(&line[..n]), Some(mask));
        }
        assert!(layered > 0);
        assert!(roots_mask(&[]) == 0);
    }

    #[test]
    fn the_layer_service_is_a_voucher_with_its_own_root_and_a_native_client() {
        use proto_process::{LAYER, NOTARY, ROOT_LAYER, root_of};
        assert!(VOUCHERS.contains(&LAYER_SERVICE));
        assert!(!SET_ID_VOUCHERS.contains(&LAYER_SERVICE));
        assert_eq!(notary_mark(LAYER_SERVICE), NOTARY | LAYER);
        assert_eq!(root_of(notary_mark(LAYER_SERVICE)), Some(ROOT_LAYER));
        assert!(DATA_SERVICE_CLIENTS.contains(&LAYER_SERVICE));
        assert!(BOOT_PROFILE_CLIENTS.contains(&LAYER_SERVICE));
        assert_eq!(
            ROOT_SERVICES
                .iter()
                .filter(|(_, mark)| *mark == LAYER)
                .map(|(name, _)| *name)
                .collect::<Vec<_>>(),
            [LAYER_SERVICE]
        );
        for name in [
            "clock",
            RAM_SERVICE,
            DATA_SERVICE,
            PACKAGE_SERVICE,
            PIPE_SERVICE,
        ] {
            assert_eq!(notary_mark(name) & LAYER, 0, "{name}");
        }
        // Its session with the data service has the label of a native client, and a POSIX record of
        // the same name never gets it.
        let native = client(LAYER_SERVICE, 34, 34, &[DATA_SERVICE, RAM_SERVICE]);
        assert_eq!(
            data_mark(&native, DATA_SERVICE.as_bytes()),
            Some(proto_data::SERVICE)
        );
        let posix = client(LAYER_SERVICE, 30, 30, &[DATA_SERVICE, PROCESS_SERVICE]);
        assert_eq!(data_mark(&posix, DATA_SERVICE.as_bytes()), None);
    }

    /// Every table that has the data file service (the tables of the images are `all_tables`, the
    /// probes of the volume and the stop probe are listed beside them).
    fn data_tables() -> Vec<&'static [Record]> {
        let mut tables = all_tables();
        tables.push(pkg::DATA_PROBE_TABLE);
        tables.push(pkg::DATAKEY_PROBE_TABLE);
        tables.push(shutdown::STOP_TABLE);
        tables.push(frame::TABLE);
        tables
    }

    /// The label of the data file service goes to the native clients of DATA_SERVICE_CLIENTS and
    /// to nobody else: no other record of any table, no other service, and no POSIX process that
    /// carries the name of a listed client.
    #[test]
    fn the_service_label_of_the_data_file_service_goes_to_its_native_clients_only() {
        let mut given = 0;
        for table in data_tables() {
            for r in table {
                let mark = data_mark(r, DATA_SERVICE.as_bytes());
                let wanted = DATA_SERVICE_CLIENTS.contains(&r.name) && !r.is_posix();
                assert_eq!(mark, wanted.then_some(proto_data::SERVICE), "{}", r.name);
                given += usize::from(mark.is_some());
                for other in [
                    RAM_SERVICE,
                    PIPE_SERVICE,
                    NET_SERVICE,
                    "datadisk",
                    "posix",
                    "gpu",
                ] {
                    assert_eq!(
                        data_mark(r, other.as_bytes()),
                        None,
                        "{} for {other}",
                        r.name
                    );
                }
            }
        }
        assert!(given >= 3, "{given}");
        // A POSIX record of the name of a listed client never gets it.
        for name in DATA_SERVICE_CLIENTS {
            let posix = client(name, 30, 30, &[DATA_SERVICE, PROCESS_SERVICE]);
            assert!(posix.is_posix());
            assert_eq!(data_mark(&posix, DATA_SERVICE.as_bytes()), None, "{name}");
            let native = client(name, 30, 30, &[DATA_SERVICE]);
            assert_eq!(
                data_mark(&native, DATA_SERVICE.as_bytes()),
                Some(proto_data::SERVICE)
            );
        }
        // A session the service makes itself (OWN) never reads as a native client.
        assert!(proto_data::is_service(proto_data::SERVICE | 7));
        assert!(!proto_data::is_service(
            proto_data::SERVICE | proto_data::OWN
        ));
    }

    /// DATA_SERVICE_CLIENTS holds every native client of `datafs` in every table, and nothing that
    /// is no client in any table: a client left out would find its session without an identity.
    #[test]
    fn the_list_of_native_clients_of_the_data_file_service_is_every_one_of_every_table() {
        let mut found: Vec<&str> = Vec::new();
        for table in data_tables() {
            for r in table {
                if r.connects.contains(&DATA_SERVICE) && !r.is_posix() {
                    assert!(
                        DATA_SERVICE_CLIENTS.contains(&r.name),
                        "{} is a client",
                        r.name
                    );
                    found.push(r.name);
                }
                // A POSIX process does not connect to the data service by init's table: the
                // reporter alone does, for STATS, and its session has no mark (`data_mark`).
                assert!(
                    !(r.connects.contains(&DATA_SERVICE) && r.is_posix()) || r.name == "cwrelay",
                    "{}",
                    r.name
                );
            }
        }
        for name in DATA_SERVICE_CLIENTS {
            assert!(found.contains(name), "{name} is in no table as a client");
        }
    }

    /// The data file service is a voucher whose notary session carries the mark of its root (it
    /// registers the root the process service hands to every process with TakeRoot) and no other:
    /// no right to say a file is set-ID, and it is not a POSIX process, so `connects` has no
    /// `posix` (a record that connects to it is one, and gets no notary session). No other
    /// service of any table gets the mark.
    #[test]
    fn the_layer_service_is_marked_broken_after_three_exits_of_a_stalled_build() {
        // The code 8 is `layerd::buildwatch::STALL_EXIT_CODE` (a test of xtask keeps the two equal).
        assert_eq!(
            pkg::LAYERD.broken_after,
            Some((8, 3, 2 * crate::restart::WINDOW_NS))
        );
        // No other record names an exit code but the data file service's stuck exit, the early
        // stop of the Pi 5's `rp1`, the pin service that finds no bank, the SD card driver's
        // controller that does not reset and the power service of the radio chip, whose refusal a
        // new start would repeat.
        let named: Vec<&str> = table()
            .iter()
            .filter(|r| r.broken_after.is_some())
            .map(|r| r.name)
            .collect();
        assert!(
            named.iter().all(
                |n| ["layerd", "datafs", "rp1", "gpio", "datadisk", "radio-power"].contains(n)
            ),
            "{named:?}"
        );
    }

    #[test]
    fn the_data_file_service_is_a_plain_voucher() {
        assert!(VOUCHERS.contains(&DATA_SERVICE));
        assert_eq!(
            notary_mark(DATA_SERVICE),
            proto_process::NOTARY | proto_process::DATAFS
        );
        assert_eq!(
            proto_process::root_of(notary_mark(DATA_SERVICE)),
            Some(proto_process::ROOT_DATA)
        );
        assert!(!SET_ID_VOUCHERS.contains(&DATA_SERVICE));
        // The mark goes to the data service alone, whatever else a table holds.
        for name in [
            "clock",
            RAM_SERVICE,
            TERMINAL_SERVICE,
            PIPE_SERVICE,
            NET_SERVICE,
        ] {
            assert_eq!(notary_mark(name) & proto_process::DATAFS, 0, "{name}");
        }
        assert_eq!(
            ROOT_SERVICES
                .iter()
                .filter(|(_, mark)| *mark == proto_process::DATAFS)
                .map(|(name, _)| *name)
                .collect::<Vec<_>>(),
            [DATA_SERVICE]
        );
        for table in data_tables() {
            for r in table.iter().filter(|r| r.name == DATA_SERVICE) {
                assert!(!r.is_posix() && !r.is_client());
                assert!(!r.connects.contains(&PROCESS_SERVICE));
                // Where the table has a clock service, the data service connects to it.
                let has_clock = table.iter().any(|c| c.name == CLOCK_SERVICE);
                assert_eq!(r.connects.contains(&CLOCK_SERVICE), has_clock);
            }
        }
    }

    /// No table has two records with the name of a service that holds a
    /// root mark, so each mark has at most one holder.
    #[test]
    fn each_root_mark_has_one_holder_in_a_table() {
        for table in all_tables() {
            for &(service, _) in ROOT_SERVICES {
                let holders = table.iter().filter(|r| r.name == service).count();
                assert!(holders <= 1, "{service}: {holders} records");
            }
        }
    }

    /// A record `name` with the budgets `budgets`, a service at level 40.
    fn budgeted(name: &'static str, budgets: &'static [Budget]) -> Record {
        Record {
            budgets,
            ..service(name, 40, 40)
        }
    }

    const fn budget(name: &'static str, cpu: u8, c_ns: u64, t_ns: u64) -> Budget {
        Budget {
            name,
            cpu,
            c_ns,
            t_ns,
            low: 1,
        }
    }

    #[test]
    fn the_low_levels_have_a_cap_of_their_own() {
        static FOUR: [Budget; 1] = [budget("four", 0, 40_000, 1_000_000)];
        static MORE: [Budget; 1] = [budget("more", 0, 41_000, 1_000_000)];
        static HIGH: [Budget; 1] = [budget("high", 0, 750_000, 1_000_000)];
        let at = |name, budgets, level| {
            let mut r = budgeted(name, budgets);
            r.priority = level;
            r.ceiling = level;
            r
        };
        // 4 % at level 32 passes beside a CPU the levels above 32 fill to their cap.
        let full = [at("a", &HIGH, 33), at("b", &FOUR, 32)];
        assert!(check(&full).is_ok(), "{:?}", check(&full));
        assert_eq!(
            check(&[at("b", &MORE, 32)]),
            Err(TableError::LowBudgetShare {
                cpu: 0,
                ppm: 41_000
            })
        );
        // Level 33 counts against the first cap.
        assert_eq!(
            check(&[at("a", &HIGH, 33), at("b", &MORE, 33)]),
            Err(TableError::BudgetShare {
                cpu: 0,
                ppm: 791_000
            })
        );
    }

    #[test]
    fn the_budgets_of_a_cpu_take_three_quarters_of_it_at_most() {
        static HALF: [Budget; 1] = [budget("half", 0, 500_000, 1_000_000)];
        static QUARTER: [Budget; 1] = [budget("quarter", 0, 1_250_000, 5_000_000)];
        static MORE: [Budget; 1] = [budget("more", 0, 10_000, 1_000_000)];
        static ON_ONE: [Budget; 1] = [budget("one", 1, 700_000, 1_000_000)];
        let table = |a: Record, b: Record| -> Vec<Record> { vec![a, b] };
        // 50 % and 25 % on CPU 0 are the 75 % the table allows.
        let both = table(budgeted("a", &HALF), budgeted("b", &QUARTER));
        assert!(check(&both).is_ok(), "{:?}", check(&both));
        // A little more is refused, and the error says which CPU and how much.
        let over = vec![
            budgeted("a", &HALF),
            budgeted("b", &QUARTER),
            budgeted("c", &MORE),
        ];
        assert_eq!(
            check(&over),
            Err(TableError::BudgetShare {
                cpu: 0,
                ppm: 760_000
            })
        );
        assert!(refused(&over).contains("CPU 0"), "{}", refused(&over));
        // The sums are those of each CPU: 70 % more on CPU 1 does not count on CPU 0.
        let apart = vec![budgeted("a", &HALF), budgeted("b", &ON_ONE)];
        assert!(check(&apart).is_ok());
        // Rounding goes up: a share a part per million over the limit is refused.
        static EDGE: [Budget; 2] = [
            budget("edge", 0, 750_001, 1_000_000),
            budget("zero", 2, 10_000, 1_000_000),
        ];
        assert_eq!(
            check(&[budgeted("a", &EDGE)]),
            Err(TableError::BudgetShare {
                cpu: 0,
                ppm: 750_001
            })
        );
        // CPU 1 has a reserve of its own: its budgets fit up to the limit less that reserve, and
        // a CPU above them (CPU 2) has none.
        static FULL1: [Budget; 1] = [budget("full", 1, 720_000, 1_000_000)];
        assert!(check(&[budgeted("a", &FULL1)]).is_ok());
        static OVER1: [Budget; 1] = [budget("over", 1, 720_001, 1_000_000)];
        assert_eq!(
            check(&[budgeted("a", &OVER1)]),
            Err(TableError::BudgetShare {
                cpu: 1,
                ppm: 750_001
            })
        );
        static FULL2: [Budget; 1] = [budget("full", 2, 750_000, 1_000_000)];
        assert!(check(&[budgeted("a", &FULL2)]).is_ok());
        assert_eq!(CPU0_RESERVE_PPM, 0);
        assert_eq!(CPU1_RESERVE_PPM, 30_000);
    }

    #[test]
    fn init_passes_the_free_level_of_the_record_to_process_create() {
        assert_eq!(free_of(&ramfs::RAM_FIFO_CLOCKED), 31);
        assert_eq!(free_of(&ramfs::PIPE), 31);
        assert_eq!(free_of(&ramfs::TTY), 31);
        assert_eq!(free_of(&net::NETD), 0);
    }

    /// A control loop of the band, the service of its pins, the file service and the switch, as the
    /// decision note of the band has them.
    fn band() -> [Record; 4] {
        static PINS: [Budget; 1] = [Budget {
            low: 32,
            ..budget("band", 3, 50_000, 1_000_000)
        }];
        static LOOP: [Budget; 1] = [Budget {
            low: 30,
            ..budget("band", 3, 100_000, 1_000_000)
        }];
        [
            Record {
                free: 31,
                calls_at: 31,
                cpus: 1 << 3,
                budgets: &PINS,
                ..service("pins", 60, 60)
            },
            service("files", 48, 48),
            service(NET_SERVICE, 48, levels::NETD_SWITCH.level),
            Record {
                free: 30,
                calls_at: 30,
                band_calls: Some("pins"),
                cpus: 1 << 3,
                budgets: &LOOP,
                ..client("loop", 59, 59, &["pins", "files"])
            },
        ]
    }

    /// A budget on CPU 1 of the network service is a stack's: a record of the band may share it.
    #[test]
    fn a_record_of_the_band_may_share_a_cpu_with_a_stack_of_the_network_service() {
        static ONE: [Budget; 1] = [Budget {
            low: 30,
            ..budget("band", 1, 100_000, 1_000_000)
        }];
        let [_, _, net, control] = band();
        let near = Record {
            connects: &[],
            band_calls: None,
            cpus: 1 << 1,
            budgets: &ONE,
            ..control
        };
        assert_eq!(check(&[net, near]).map(|_| ()), Ok(()));
    }

    /// The image of the wake-up latency on EC2: refused but for its exception.
    #[test]
    fn the_wake_up_latency_stands_beside_the_switch_by_its_exception_alone() {
        let refused = |rule| {
            Err(TableError::Band {
                record: "pc-capture",
                rule,
            })
        };
        assert_eq!(check_band_but(aws::TABLE_WAKE, &[]), refused(BandRule::Cpu));
        assert_eq!(check_band_but(aws::TABLE_WAKE, &["pc-capture"]), Ok(()));
        let one = aws::TABLE_WAKE.iter().map(|r| Record {
            cpus: if in_band(r) { 1 } else { r.cpus },
            ..*r
        });
        let one: Vec<Record> = one.collect();
        assert_eq!(check_band_but(&one, &[]), refused(BandRule::Switch));
        assert_eq!(
            BAND_MEASUREMENT.contains(&"pc-capture"),
            cfg!(any(feature = "wake-latency", feature = "pi5-wake"))
        );
    }

    #[test]
    fn a_posix_program_is_refused_in_the_band() {
        let [pins, _, _, control] = band();
        let table = [
            Record {
                name: PROCESS_SERVICE,
                ..pins
            },
            Record {
                connects: &[PROCESS_SERVICE],
                band_calls: None,
                ..control
            },
        ];
        assert_eq!(
            check(&table).map(|_| ()),
            Err(TableError::Band {
                record: "loop",
                rule: BandRule::Posix
            })
        );
    }

    #[test]
    fn a_record_of_the_band_starts_on_the_cpu_of_its_budget_alone() {
        let [pins, files, _, control] = band();
        for r in [&pins, &control] {
            assert!(band_starts(r, 0b1111));
            assert!(!band_starts(r, 0b0011), "{}", r.name);
        }
        assert!(band_starts(&files, 0b0001));
    }

    #[test]
    fn a_record_of_the_band_keeps_its_rules() {
        assert_eq!(check(&band()).map(|_| ()), Ok(()));
        static NEAR: [Budget; 1] = [Budget {
            low: 30,
            ..budget("band", 0, 100_000, 1_000_000)
        }];
        static HIGH: [Budget; 1] = [Budget {
            low: 32,
            ..budget("band", 3, 100_000, 1_000_000)
        }];
        const PINS: usize = 0;
        const FILES: usize = 1;
        const LOOP: usize = 3;
        type Change = fn(&mut Record);
        let rows: [(usize, BandRule, Change); 17] = [
            (LOOP, BandRule::Budget, |r| (r.budgets, r.free) = (&[], 0)),
            (LOOP, BandRule::Free, |r| r.free = 0),
            (LOOP, BandRule::Free, |r| r.free = 32),
            (LOOP, BandRule::Low, |r| r.budgets = &HIGH),
            (LOOP, BandRule::CallsAt, |r| r.calls_at = 32),
            (LOOP, BandRule::CallsAt, |r| r.calls_at = 58),
            (LOOP, BandRule::CallsAt, |r| {
                (r.calls_at, r.connects) = (0, &["pins"]);
            }),
            // A service under the band, one that is no connection, and one on another CPU.
            (LOOP, BandRule::Service, |r| r.band_calls = Some("files")),
            (LOOP, BandRule::Service, |r| {
                r.band_calls = Some(NET_SERVICE)
            }),
            (LOOP, BandRule::Service, |r| r.ceiling = 61),
            (PINS, BandRule::Service, |r| r.band_calls = Some("files")),
            (FILES, BandRule::Service, |r| r.band_calls = Some("pins")),
            (LOOP, BandRule::Cpu, |r| r.cpus = 1 << 2),
            (PINS, BandRule::Cpu, |r| r.cpus = 0b1111),
            // The ceiling alone in the band.
            (PINS, BandRule::Base, |r| r.priority = 33),
            (PINS, BandRule::Budget, |r| (r.budgets, r.free) = (&[], 0)),
            (LOOP, BandRule::Switch, |r| {
                (r.budgets, r.band_calls, r.cpus) = (&NEAR, None, 1);
            }),
        ];
        for (n, (place, rule, change)) in rows.into_iter().enumerate() {
            let mut table = band();
            change(&mut table[place]);
            // A `calls_at` of the band puts the file service below its client first.
            if rule == BandRule::CallsAt && table[place].calls_at > 48 {
                table[place].connects = &["pins"];
            }
            let record = table[place].name;
            assert_eq!(
                check(&table).map(|_| ()),
                Err(TableError::Band { record, rule }),
                "row {n}"
            );
        }
    }

    #[test]
    fn the_free_level_stays_under_the_ceiling_and_under_the_level_of_a_record_with_budgets() {
        static ONE: [Budget; 1] = [budget("one", 0, 100_000, 1_000_000)];
        // `service` stands at 40 with the ceiling 40.
        let with = |free: u8, budgets: &'static [Budget]| Record {
            free,
            budgets,
            ..service("svc", 40, 40)
        };
        assert!(check_one(with(0, &[])).is_ok());
        assert!(check_one(with(31, &ONE)).is_ok());
        assert!(check_one(with(0, &ONE)).is_ok());
        // A record without budgets never binds: a `free` on it holds its threads down for good.
        for bad in [
            with(40, &[]),
            with(31, &[]),
            with(1, &[]),
            with(41, &[]),
            with(41, &ONE),
            with(40, &ONE),
        ] {
            assert_eq!(
                check_one(bad),
                Err(TableError::Free { record: "svc" }),
                "{bad:?}"
            );
        }
        // A POSIX record keeps the same rule: the process service passes its `free` on.
        let posix = |free| Record {
            connects: &[PROCESS_SERVICE],
            ..with(free, &ONE)
        };
        assert!(check_free(&[posix(31)]).is_ok());
        assert_eq!(
            check_free(&[posix(41)]),
            Err(TableError::Free { record: "svc" })
        );
    }

    #[test]
    fn the_services_of_the_files_pipes_and_terminal_have_budgets_under_their_levels() {
        // Each binds `serve`, on CPU 0, to its request thread; the threads it does not bind
        // work at `SERVICE_FREE`.
        for (record, c_ns) in [(ramfs::PIPE, 75_000), (ramfs::TTY, 75_000)] {
            assert_eq!(record.budgets.len(), 1, "{}", record.name);
            let b = record.budgets[0];
            assert_eq!(
                (b.name, b.cpu, b.c_ns, b.t_ns, b.low),
                ("serve", 0, c_ns, 5_000_000, ramfs::SERVICE_LOW)
            );
            assert_eq!(record.free, ramfs::SERVICE_FREE);
            assert!(record.free < record.priority && record.free <= record.ceiling);
            assert!(start_data_names(&record) <= START_DATA_MAX);
        }
        for record in [
            ramfs::RAM_LEGACY,
            ramfs::RAM_CLOCKED,
            ramfs::RAM_FIFO_CLOCKED,
        ] {
            assert_eq!(record.free, ramfs::RAM_FREE);
            assert_eq!(record.budgets.len(), usize::from(ramfs::RAM_BUDGET_ON));
            assert!(
                record
                    .budgets
                    .iter()
                    .all(|b| (b.name, b.cpu, b.c_ns, b.t_ns, b.low)
                        == ("serve", 0, 250_000, 5_000_000, ramfs::SERVICE_LOW))
            );
        }
        // The POSIX processes end at 31: a thread of a service that has no budget never works
        // above them.
        assert_eq!(ramfs::SERVICE_FREE, 31);
        assert!(ramfs::SERVICE_FREE >= ramfs::RAM_LEGACY.priority.min(31));
    }

    #[test]
    fn the_budgets_of_cpu_zero_in_the_image_of_the_shell_leave_the_reserve() {
        // The network service (switch 40 % and stack 20 %) and the three services (5, 1.5 and
        // 1.5 %): 68 %, and the reserve of 3 % for the process service and the package
        // service, within the 75 % of the table, so 4 % are free over it.
        let on_zero: u64 = [
            net::NETD.budgets,
            ramfs::RAM_FIFO_CLOCKED.budgets,
            ramfs::PIPE.budgets,
            ramfs::TTY.budgets,
        ]
        .iter()
        .flat_map(|b| b.iter())
        .filter(|b| b.cpu == 0)
        .map(Budget::share_ppm)
        .sum();
        assert_eq!(
            on_zero,
            if ramfs::RAM_BUDGET_ON {
                680_000
            } else {
                630_000
            }
        );
        assert_eq!(BUDGET_SHARE_MAX_PPM - on_zero - CPU0_RESERVE_PPM, 70_000);
    }

    #[test]
    fn the_budgets_of_cpu_one_with_the_layer_service_worker_stay_within_the_cap() {
        // The hasher of the layer service (the seals and the checks, and with them the start from a
        // MANIFEST, which waits for it) has 1.5 ms of each 10 ms on CPU 1: 15 %, its data and change threads 25 us each (0.5 % together), and its worker (the
        // copies up and the writes of COMPOSITION) 0.5 ms of each 10 ms: 5 %. With the data file
        // service's worker (30 %) and the network stack (20 %) CPU 1 of EC2 is at 70 %, and with
        // the console driver (1.5 %) and the reserve of CPU 1 (3 %) at 74.5 % of the 75 % the table
        // allows.
        let work = pkg::LAYERD_BUDGETS
            .iter()
            .find(|b| b.name == "work")
            .unwrap();
        assert_eq!((work.cpu, work.share_ppm()), (1, 150_000));
        let copy = pkg::LAYERD_BUDGETS
            .iter()
            .find(|b| b.name == "copy")
            .unwrap();
        assert_eq!(
            (copy.cpu, copy.share_ppm(), copy.low),
            (1, 50_000, levels::ORDINARY)
        );
        let data = pkg::LAYERD_BUDGETS
            .iter()
            .find(|b| b.name == "data")
            .unwrap();
        assert_eq!(
            (data.cpu, data.share_ppm(), data.low),
            (1, 2_500, levels::ORDINARY)
        );
        // The change thread (#910) has the other half of the 50 us the data thread had.
        let changes = pkg::LAYERD_BUDGETS
            .iter()
            .find(|b| b.name == "changes")
            .unwrap();
        assert_eq!(
            (changes.cpu, changes.share_ppm(), changes.low),
            (1, 2_500, levels::ORDINARY)
        );
        let on_one: u64 = [net::NETD.budgets, pkg::DATAFS.budgets, pkg::LAYERD.budgets]
            .iter()
            .flat_map(|b| b.iter())
            .filter(|b| b.cpu == 1)
            .map(Budget::share_ppm)
            .sum();
        assert_eq!(on_one, 705_000);
        assert!(on_one + CPU1_RESERVE_PPM <= BUDGET_SHARE_MAX_PPM);
    }

    #[test]
    fn a_budget_off_the_rules_of_the_call_is_refused() {
        static BAD: [[Budget; 1]; 7] = [
            [budget("short", 0, 9_999, 1_000_000)],
            [budget("long", 0, 1_000_001, 1_000_000)],
            [budget("fast", 0, 10_000, 99_999)],
            [budget("slow", 0, 100_000, abi::MAX_PERIOD_NS + 1)],
            [budget("a-name-over-sixteen-bytes", 0, 100_000, 1_000_000)],
            [budget("console", 0, 100_000, 1_000_000)],
            [budget(
                "cpu",
                kboot::bootinfo::MAX_CPUS as u8,
                100_000,
                1_000_000,
            )],
        ];
        for bad in &BAD {
            assert_eq!(
                check_one(budgeted("svc", bad)),
                Err(TableError::Budget {
                    record: "svc",
                    name: bad[0].name
                })
            );
        }
        static LOW: [Budget; 1] = [Budget {
            low: 0,
            ..budget("low", 0, 100_000, 1_000_000)
        }];
        static HIGH: [Budget; 1] = [Budget {
            low: 41,
            ..budget("high", 0, 100_000, 1_000_000)
        }];
        static TWICE: [Budget; 2] = [
            budget("twice", 0, 100_000, 1_000_000),
            budget("twice", 1, 100_000, 1_000_000),
        ];
        for bad in [&LOW[..], &HIGH[..], &TWICE[..]] {
            assert!(matches!(
                check_one(budgeted("svc", bad)),
                Err(TableError::Budget { .. })
            ));
        }
        // The rules' edges pass: the least C and T, C equal to T, `low` the record's level.
        static EDGES: [Budget; 3] = [
            budget("least", 0, 10_000, 100_000),
            Budget {
                low: 40,
                ..budget("low-top", 1, 100_000, 100_000)
            },
            budget("whole", 2, 100_000, 100_000),
        ];
        assert!(
            check_one(budgeted("svc", &EDGES)).is_err(),
            "100 % on CPU 1"
        );
        assert!(check_one(budgeted("svc", &EDGES[..1])).is_ok());
        // The longest T passes.
        static LONGEST: [Budget; 1] = [budget("longest", 0, 100_000, abi::MAX_PERIOD_NS)];
        assert!(check_one(budgeted("svc", &LONGEST)).is_ok());
    }

    /// A budget whose `low` is the record's own level never demotes the thread: only a record at
    /// level 1, which has no level below it, may have one, and its budget takes no share. At any
    /// other level the table is refused, whether the budget is small or not.
    #[test]
    fn a_budget_that_never_demotes_is_refused_above_level_1_and_takes_no_share_at_level_1() {
        static SAME: [Budget; 1] = [Budget {
            low: 40,
            ..budget("same", 0, 10_000, 1_000_000)
        }];
        assert_eq!(
            check_one(budgeted("svc", &SAME)),
            Err(TableError::Budget {
                record: "svc",
                name: "same"
            })
        );
        // One below the level passes.
        static BELOW: [Budget; 1] = [Budget {
            low: 39,
            ..budget("below", 0, 10_000, 1_000_000)
        }];
        assert!(check_one(budgeted("svc", &BELOW)).is_ok());
        // At level 1, `low` 1 passes, and even 90 % of CPU 0 takes no share.
        static FLOOR: [Budget; 1] = [budget("floor", 0, 900_000, 1_000_000)];
        let floor = Record {
            budgets: &FLOOR,
            ..service("floor", 1, 2)
        };
        assert!(check_one(floor).is_ok());
        assert!(!FLOOR[0].takes_share(1));
        assert!(FLOOR[0].takes_share(2));
        // A record at level 2 with the same budget is over the share of the low levels.
        let two = Record {
            budgets: &FLOOR,
            ..service("two", 2, 3)
        };
        assert!(matches!(
            check_one(two),
            Err(TableError::LowBudgetShare { .. })
        ));
    }

    #[test]
    fn the_network_service_has_the_budgets_of_the_layout_in_the_images_of_one_device() {
        let names: Vec<_> = net::NETD_BUDGETS.iter().map(|b| b.name).collect();
        assert_eq!(names, ["switch", "stack0", "stack1"]);
        let share = |cpu: u8| {
            net::NETD_BUDGETS
                .iter()
                .filter(|b| b.cpu == cpu)
                .map(Budget::share_ppm)
                .sum::<u64>()
        };
        // The switch 40 % and the stack 20 % of CPU 0, within the 75 % of the
        // table, and the stack 20 % of CPU 1.
        assert_eq!((share(0), share(1)), (600_000, 200_000));
        assert!(share(0) <= BUDGET_SHARE_MAX_PPM);
        // The switch thread is a level above the stack, and both fall to level 1.
        assert!(net::NETD_BUDGETS.iter().all(|b| b.low == 1));
        // Every record of one device has them, and the instance on CPU 1 has its
        // own: the budgets name the CPUs of NETD_CPUS. The records of two devices
        // have no room for them in their start data and the probes of the claim
        // of the second device run with none.
        for record in [net::NETD_VZ2, net::NETD_TWO] {
            assert!(record.budgets.is_empty());
        }
        for record in [
            net::NETD,
            net::NETD_VZ,
            net::NETD_VZ_TSO,
            net::NETD_SWITCH,
            net::NETD_VZ_SWITCH,
            aws::NET,
        ] {
            assert_eq!(record.budgets, net::NETD_BUDGETS);
            assert!(start_data_names(&record) <= START_DATA_MAX);
            for b in record.budgets {
                assert!(record.cpus >> b.cpu & 1 != 0, "{}", b.name);
            }
        }
    }
}
