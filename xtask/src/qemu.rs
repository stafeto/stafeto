// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Running QEMU with a deadline and judging its console output.

use crate::loader_watch::{self, FAILED_MARKER, Loader};
use std::io::{Read, Write};
use std::ops::Range;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Console on stdio, no window, no monitor: for runs whose output is parsed.
pub const HEADLESS: &[&str] = &["-display", "none", "-serial", "stdio", "-monitor", "none"];

/// Virtual time counts instructions, one per 2^4 ns, which at the 62.5 MHz
/// of the counter is one per tick; with `sleep=off` it jumps to the next
/// timer deadline while the CPU sleeps in `wfi`. The times of the CPU and its
/// timers are the same in every run. A wait for a device that QEMU serves in
/// its main loop thread (a bottom half, as the virtio-gpu control queue is)
/// counts the instructions or the jump of the clock that pass until that thread
/// has run, so on a loaded host it is longer than on a quiet one. An idle kernel
/// with no deadline stops time and hangs.
pub const ICOUNT: &[&str] = &["-icount", "shift=4,sleep=off"];

/// A QEMU machine type with its options, a CPU model and an accelerator.
pub struct Machine {
    /// How xtask's lines of results name the machine.
    pub name: &'static str,
    pub machine: &'static str,
    pub cpu: &'static str,
    pub memory: &'static str,
    /// `-accel`: `tcg`, QEMU's own emulation, or `hvf` with its GIC
    /// pinned (HVF_V3, HVF_V2).
    pub accel: &'static str,
}

impl Machine {
    /// Whether the machine runs under HVF, where an address with no device
    /// reads as 0 (hvf_verdict).
    pub fn is_hvf(&self) -> bool {
        self.accel.starts_with("hvf")
    }

    /// How the kernel on this machine reaches PSCI, as its boot report
    /// names it: through SMC when it is entered at EL2
    /// (`virtualization=on`), through HVC otherwise.
    pub fn psci(&self) -> &'static str {
        if self.machine.contains("virtualization=on") {
            "Smc"
        } else {
            "Hvc"
        }
    }

    /// Whether the machine has an ITS and its network device raises MSI-X
    /// (VIRT_ITS): the images then carry init's feature `net-its` and the
    /// device is a virtio-net-pci (`net_on`).
    pub fn msi(&self) -> bool {
        self.machine.contains("its=on")
    }

    /// `memory` in bytes: a count of MiB with `M` or of GiB with `G`.
    pub fn ram(&self) -> u64 {
        let (count, unit) = self.memory.split_at(self.memory.len() - 1);
        let count: u64 = count.parse().expect("a count of MiB or GiB");
        match unit {
            "M" => count << 20,
            "G" => count << 30,
            _ => panic!("{}: not in M or G", self.memory),
        }
    }
}

/// The machine of the spec: the kernel is entered at EL1, PSCI goes through HVC.
pub const VIRT: Machine = Machine {
    name: "512M",
    machine: "virt,gic-version=2,highmem-ecam=off",
    cpu: "cortex-a72",
    memory: "512M",
    accel: "tcg",
};

/// The spec machine with 1 GiB: the machine of the full image. Init sizes the
/// pool of the process service at boot, so the full image would fit a smaller
/// machine too; 1 GiB is the release's choice (docs/packages.md, "Images on
/// layers").
pub const VIRT_1G: Machine = Machine {
    name: "1G",
    machine: "virt,gic-version=2,highmem-ecam=off",
    cpu: "cortex-a72",
    memory: "1G",
    accel: "tcg",
};

/// The kernel is entered at EL2, as on the PinePhone's Cortex-A53; PSCI then
/// goes through SMC.
pub const VIRT_EL2: Machine = Machine {
    name: "EL2",
    machine: "virt,gic-version=2,highmem-ecam=off,virtualization=on",
    cpu: "cortex-a53",
    memory: "512M",
    accel: "tcg",
};

/// The spec machine with 2 GiB and the PinePhone's Cortex-A53: RAM spans
/// two GiBs, and the second one is not in the boot page tables. The A53
/// reports a VIPT instruction cache, so the kernel tests take that path of
/// the cache maintenance too; the kernel is entered at EL1 and PSCI goes
/// through HVC, as on VIRT.
pub const VIRT_2G: Machine = Machine {
    name: "2G",
    machine: "virt,gic-version=2,highmem-ecam=off",
    cpu: "cortex-a53",
    memory: "2G",
    accel: "tcg",
};

/// The spec machine with QEMU's GICv3 in place of the GICv2 (spec 9, 15.2):
/// the kernel takes the version from the device tree.
pub const VIRT_V3: Machine = Machine {
    name: "GICv3",
    machine: "virt,gic-version=3,highmem-ecam=off",
    cpu: "cortex-a72",
    memory: "512M",
    accel: "tcg",
};

/// VIRT_EL2 with the GICv3: head.S opens the GICv3 system registers to EL1
/// before it drops there.
pub const VIRT_EL2_V3: Machine = Machine {
    name: "EL2 GICv3",
    machine: "virt,gic-version=3,highmem-ecam=off,virtualization=on",
    cpu: "cortex-a53",
    memory: "512M",
    accel: "tcg",
};

/// The spec machine under HVF on Apple silicon (spec 14, 15.2) with
/// Apple's GICv3 in the macOS kernel. kernel-irqchip is pinned: its
/// default depends on the version of the `virt` machine. The kernel is
/// entered at EL1; the entry at EL2 is the TCG machines' to check.
pub const HVF_V3: Machine = Machine {
    name: "HVF GICv3",
    machine: "virt,gic-version=3,highmem-ecam=off",
    cpu: "host",
    memory: "512M",
    accel: "hvf,kernel-irqchip=on",
};

/// The spec machine under HVF with QEMU's GICv2, which HVF allows only
/// with kernel-irqchip off: the GICv2 driver on a real processor's caches
/// and barriers, as the PinePhone's GIC-400 will have them.
pub const HVF_V2: Machine = Machine {
    name: "HVF GICv2",
    machine: "virt,gic-version=2,highmem-ecam=off",
    cpu: "host",
    memory: "512M",
    accel: "hvf,kernel-irqchip=off",
};

/// HVF_V2 with 2 GiB: the machine of the probe `switch-response` under HVF (`STAFETO_SWR_HVF=1`),
/// which gives the switch's costs of instructions on the real processor.
pub const HVF_V2_2G: Machine = Machine {
    name: "HVF GICv2 2G",
    machine: "virt,gic-version=2,highmem-ecam=off",
    cpu: "host",
    memory: "2G",
    accel: "hvf,kernel-irqchip=off",
};

/// HVF_V2 with 1 GiB: the machine of the images of Mesa (`gles-probe load --hvf`), whose
/// programs need more than 512 MiB.
pub const HVF_V2_1G: Machine = Machine {
    name: "HVF GICv2 1G",
    machine: "virt,gic-version=2,highmem-ecam=off",
    cpu: "host",
    memory: "1G",
    accel: "hvf,kernel-irqchip=off",
};

/// The GICv3 machine with its ITS named (QEMU's default with GICv3, written
/// so that the machine says it): the network service drives a
/// virtio-net-pci with a vector of MSI-X a queue through the kernel's ITS
/// and LPIs (`net_on`; init's record `NETD_ITS`).
pub const VIRT_ITS: Machine = Machine {
    name: "ITS",
    machine: "virt,gic-version=3,its=on,highmem-ecam=off",
    cpu: "cortex-a72",
    memory: "512M",
    accel: "tcg",
};

/// The machines a command may name by their `name`.
pub const MACHINES: [&Machine; 8] = [
    &VIRT,
    &VIRT_EL2,
    &VIRT_2G,
    &VIRT_V3,
    &VIRT_EL2_V3,
    &HVF_V3,
    &HVF_V2,
    &VIRT_ITS,
];

/// The machine of MACHINES named `name`, VIRT when there is no name.
pub fn machine(name: Option<&String>) -> Result<&'static Machine, String> {
    let Some(name) = name else {
        return Ok(&VIRT);
    };
    MACHINES
        .into_iter()
        .find(|m| m.name == name)
        .ok_or_else(|| {
            let names: Vec<_> = MACHINES.iter().map(|m| m.name).collect();
            format!("no machine {name:?}; machines: {names:?}")
        })
}

/// The Virtio entropy device every run has (services/virtio-rng): modern
/// virtio-mmio, as the Virtio PCI of Apple VZ is, pinned to the transport
/// init's table names, 31 (`entropy.rs`), whatever other devices a run
/// adds. An idle device raises no interrupt, and a driver only the images
/// of the entropy probes start.
pub const ENTROPY: &[&str] = &[
    "-global",
    "virtio-mmio.force-legacy=false",
    "-device",
    "virtio-rng-device,bus=virtio-mmio-bus.31",
];

/// No default network card. QEMU built with slirp gives the `virt` machine a
/// `virtio-net-pci` on user-mode networking when the command line names no
/// network option; every run drops it, and the network probes add their own
/// device on a virtio-mmio transport (`net`).
pub const NO_NIC: &[&str] = &["-nic", "none"];

/// The Virtio GPU of the display service (services/virtio-gpu), on the
/// transport init's table names, 23 (`table/gpu.rs`): address 0xa002e00,
/// INTID 71. Its page 0xa002000 also covers the empty transports 16 to 22, which no other device may take. The
/// screen's mode is the device's `xres` and `yres`, which the driver reads from the device's
/// display information (`screen`: 640 by 400 unless a run asks for another). The images that
/// run the service add these arguments (the display probes), the other runs have no GPU.
pub fn gpu_args() -> Vec<String> {
    let mode = screen();
    vec![
        "-device".to_owned(),
        format!(
            "virtio-gpu-device,bus=virtio-mmio-bus.23,xres={},yres={}",
            mode.width, mode.height
        ),
    ]
}

/// The environment variable that carries the screen's mode of a run, `WIDTHxHEIGHT`
/// (`--screen` of the commands that take it sets it).
pub const SCREEN_VARIABLE: &str = "STAFETO_SCREEN";

/// The mode `text` names: `WIDTHxHEIGHT` in points, within the bounds of the display
/// service (`proto_gpu::Mode::check`), the refusal says which bound.
pub fn parse_screen(text: &str) -> Result<proto_gpu::Mode, String> {
    let bad = || format!("the screen {text:?} is no WIDTHxHEIGHT of whole points");
    let (w, h) = text.split_once('x').ok_or_else(bad)?;
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(w) || !digits(h) {
        return Err(bad());
    }
    let mode = proto_gpu::Mode::new(w.parse().map_err(|_| bad())?, h.parse().map_err(|_| bad())?);
    mode.check()
        .map_err(|why| format!("the screen {text}: {why}"))?;
    Ok(mode)
}

/// The pages of each of the display driver's buffers in the images that ship (`table::gpu`,
/// `SCREEN_PAGES` without the feature `screen-large`).
pub const SHIPPED_SCREEN_PAGES: u64 = 256;

/// Whether the screen of this run needs the probe table with the large buffers (the feature
/// `screen-large` of init): its pages are more than the shipped images have.
pub fn needs_large_buffers() -> bool {
    screen().pages() > SHIPPED_SCREEN_PAGES
}

/// A text of a table of expected lines (written for the default mode: `640x400`, `stride
/// 2560`) as the run's mode says it.
pub fn at_screen(text: &str) -> String {
    at_mode(text, &screen())
}

/// `at_screen` for the mode `mode`.
pub fn at_mode(text: &str, mode: &proto_gpu::Mode) -> String {
    let default = proto_gpu::Mode::DEFAULT;
    if *mode == default {
        return text.to_owned();
    }
    text.replace(
        &format!("{}x{}", default.width, default.height),
        &format!("{}x{}", mode.width, mode.height),
    )
    .replace(
        &format!("stride {}", default.stride()),
        &format!("stride {}", mode.stride()),
    )
}

thread_local! {
    /// The mode a job of `ci` asks for on its own thread (`with_screen`).
    static SCREEN_OF_JOB: std::cell::Cell<Option<proto_gpu::Mode>> = const { std::cell::Cell::new(None) };
}

/// Runs `job` with `mode` as the screen of this thread: the jobs of `ci` run on threads of one
/// process, so the mode of one job is no variable of the process. The probes read it with
/// `screen` on the thread of their job.
pub fn with_screen<T>(mode: proto_gpu::Mode, job: impl FnOnce() -> T) -> T {
    let before = SCREEN_OF_JOB.with(|cell| cell.replace(Some(mode)));
    let result = job();
    SCREEN_OF_JOB.with(|cell| cell.set(before));
    result
}

/// The screen's mode of this run: the one the job of the thread asks for (`with_screen`), else
/// `STAFETO_SCREEN`, else the default mode. A value that `parse_screen` refuses ends the program
/// (`take_screen_option` says so first).
pub fn screen() -> proto_gpu::Mode {
    if let Some(mode) = SCREEN_OF_JOB.with(std::cell::Cell::get) {
        return mode;
    }
    match std::env::var(SCREEN_VARIABLE) {
        Ok(text) => parse_screen(&text).unwrap_or_else(|why| {
            eprintln!("xtask: {SCREEN_VARIABLE}: {why}");
            std::process::exit(1)
        }),
        Err(_) => proto_gpu::Mode::DEFAULT,
    }
}

/// The trace events of QEMU's virtio-gpu that the display probes read
/// (hw/display/trace-events): `virtio_gpu_update_cursor` with `"scanout %d,
/// x %d, y %d, %s, res 0x%x"` (the `%s` is `move` or `update`) and
/// `virtio_gpu_cmd_set_scanout` with `"id %d, res 0x%x, w %d, h %d, x %d,
/// y %d"`.
pub const GPU_TRACE_EVENTS: [&str; 2] = ["virtio_gpu_update_cursor", "virtio_gpu_cmd_set_scanout"];

/// The arguments that write those events to `file`. The build of QEMU in CI
/// has the default `log` backend, which writes through the log (`-D`), so
/// `-trace enable=` and `-D` are enough. A QEMU built with another trace
/// backend writes no file, which `parse_gpu_trace` of an empty file
/// reports.
pub fn gpu_trace(file: &Path) -> Vec<String> {
    let mut args = Vec::new();
    for event in GPU_TRACE_EVENTS {
        args.push("-trace".to_owned());
        args.push(format!("enable={event}"));
    }
    args.extend(["-D".to_owned(), file.display().to_string()]);
    args
}

/// One line of the trace of the display.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpuTrace {
    /// SET_SCANOUT: the scanout, the resource, the size and the place.
    Scanout {
        id: u32,
        res: u32,
        w: u32,
        h: u32,
        x: u32,
        y: u32,
    },
    /// UPDATE_CURSOR (`update`, true) or MOVE_CURSOR: the place and the
    /// resource.
    Cursor {
        update: bool,
        x: u32,
        y: u32,
        res: u32,
    },
}

/// The number after `key ` in the comma separated fields of `text`;
/// `0x` for a hexadecimal one.
fn trace_field(text: &str, key: &str) -> Option<u32> {
    let value = text
        .split(", ")
        .find_map(|f| f.strip_prefix(key)?.strip_prefix(' '))?;
    match value.strip_prefix("0x") {
        Some(hex) => u32::from_str_radix(hex, 16).ok(),
        None => value.parse().ok(),
    }
}

/// The events of the display in the text of the trace file, in order.
/// A line that is not one of the two events is passed over. An error says
/// what an empty result means: no line of the file is an event.
pub fn parse_gpu_trace(text: &str) -> Result<Vec<GpuTrace>, String> {
    let mut events = Vec::new();
    for line in text.lines() {
        if let Some((_, rest)) = line.split_once("virtio_gpu_cmd_set_scanout ") {
            let field = |k| trace_field(rest, k);
            if let (Some(id), Some(res), Some(w), Some(h), Some(x), Some(y)) = (
                field("id"),
                field("res"),
                field("w"),
                field("h"),
                field("x"),
                field("y"),
            ) {
                events.push(GpuTrace::Scanout {
                    id,
                    res,
                    w,
                    h,
                    x,
                    y,
                });
            }
        } else if let Some((_, rest)) = line.split_once("virtio_gpu_update_cursor ") {
            let update = rest.split(", ").any(|f| f == "update");
            let moved = rest.split(", ").any(|f| f == "move");
            if let (true, Some(x), Some(y), Some(res)) = (
                update != moved,
                trace_field(rest, "x"),
                trace_field(rest, "y"),
                trace_field(rest, "res"),
            ) {
                events.push(GpuTrace::Cursor { update, x, y, res });
            }
        }
    }
    if events.is_empty() {
        return Err("the trace file has no event of the display: this QEMU was built with another trace backend (the Homebrew build may be one); run the probe with a QEMU configured with `--enable-trace-backends=log`, the default of ./configure".to_owned());
    }
    Ok(events)
}

/// A port of the host forwarded to a port of the guest (user-mode
/// networking: the only way in).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Forward {
    pub proto: Proto,
    pub host: u16,
    pub guest: u16,
}

/// The protocol of a forwarded port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    fn name(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
}

/// The MAC address of the guest's network device.
pub const NET_MAC: &str = "52:54:00:12:34:56";

/// The Virtio network device of the network service (services/netd), on the
/// transport init's table names, 7 (`table/net.rs`): address 0xa000e00,
/// INTID 55, on the page 0xa000000 with the empty transports 0 to 6. It
/// sits on QEMU's user-mode networking (slirp: the guest 10.0.2.15, the
/// gateway 10.0.2.2, the name server 10.0.2.3; only the echo to the
/// gateway answers a ping), with `forwards` from 127.0.0.1 of the host. The
/// variable STAFETO_PCAP names a file for a capture of every frame of the
/// guest's device. The images that run the service add these arguments.
pub fn net(forwards: &[Forward]) -> Vec<String> {
    net_with(
        format!("virtio-net-device,netdev=n0,bus=virtio-mmio-bus.7,mac={NET_MAC}"),
        forwards,
    )
}

/// `net`'s device on a user network with `restrict=on`, whose DHCP answer names no router and no
/// name server, as the answer of a direct cable may. Connections through `forwards` come in.
pub fn net_restricted(forwards: &[Forward]) -> Vec<String> {
    let mut args = net(forwards);
    args[1] += ",restrict=on";
    args
}

/// The network device of the service on machine `m`: `net`'s, or on a
/// machine with an ITS a modern virtio-net-pci at device 2 of bus 0
/// (`virtio_pci::qemu::NET`) with three vectors of MSI-X, one a queue and
/// one for the configuration, on the same user network.
pub fn net_on(m: &Machine, forwards: &[Forward]) -> Vec<String> {
    if !m.msi() {
        return net(forwards);
    }
    net_with(
        format!(
            "virtio-net-pci,netdev=n0,bus=pcie.0,addr=0x2,disable-legacy=on,disable-modern=off,vectors=3,mac={NET_MAC}"
        ),
        forwards,
    )
}

fn net_with(device: String, forwards: &[Forward]) -> Vec<String> {
    let mut netdev = String::from("user,id=n0");
    for f in forwards {
        netdev += &format!(
            ",hostfwd={}:127.0.0.1:{}-:{}",
            f.proto.name(),
            f.host,
            f.guest
        );
    }
    let mut a = vec!["-netdev".to_owned(), netdev, "-device".to_owned(), device];
    if let Some(file) = std::env::var_os("STAFETO_PCAP").filter(|f| !f.is_empty()) {
        a.push("-object".to_owned());
        a.push(format!(
            "filter-dump,id=f0,netdev=n0,file={}",
            file.to_string_lossy()
        ));
    }
    a
}

/// The mac address of the second network device of the image of two.
pub const NET_MAC_TWO: &str = "52:54:00:12:34:57";

/// The second Virtio network device of the network service, for the image
/// of two devices: transport 14 of `virt` (address 0xa001c00 on the page
/// 0xa001000, INTID 62; `table/net.rs`), on a user network of its own
/// (10.0.3.0/24: the guest 10.0.3.15, the gateway 10.0.3.2, the name server
/// 10.0.3.3). The keyboard of the input service takes transport 15 on the
/// same page, so no image that has it runs two network devices.
///
/// With `forward` a port of the host's 127.0.0.1 goes to port 81 of the
/// guest on that network (10.0.3.15): a connection there must reach no
/// socket, and the second device sends no reset.
pub fn net_two(forward: Option<u16>) -> Vec<String> {
    let forwards: Vec<Forward> = forward
        .map(|host| Forward {
            proto: Proto::Tcp,
            host,
            guest: 81,
        })
        .into_iter()
        .collect();
    net_two_with(&forwards)
}

/// The second network device with `forwards` from 127.0.0.1 of the host to
/// the second address (10.0.3.15): the echo of UDP of the program that owns
/// the device (`cargo xtask fast-probe`).
pub fn net_two_with(forwards: &[Forward]) -> Vec<String> {
    let mut netdev = String::from("user,id=n1,net=10.0.3.0/24");
    for f in forwards {
        netdev += &format!(
            ",hostfwd={}:127.0.0.1:{}-10.0.3.15:{}",
            f.proto.name(),
            f.host,
            f.guest
        );
    }
    let mut a = vec![
        "-netdev".to_owned(),
        netdev,
        "-device".to_owned(),
        format!("virtio-net-device,netdev=n1,bus=virtio-mmio-bus.14,mac={NET_MAC_TWO}"),
    ];
    // STAFETO_PCAP1 names a file for a capture of the second device's frames.
    if let Some(file) = std::env::var_os("STAFETO_PCAP1").filter(|f| !f.is_empty()) {
        a.push("-object".to_owned());
        a.push(format!(
            "filter-dump,id=f1,netdev=n1,file={}",
            file.to_string_lossy()
        ));
    }
    a
}

/// The Virtio keyboard of the input service (services/virtio-input), on
/// the transport init's table names, 15 (`table/input.rs`): address
/// 0xa001e00, INTID 63, on the page 0xa001000 with the empty transports 8 to
/// 14. The monitor's `sendkey` reaches it when no other device takes keys
/// (`-display none`). The images that run the service add these arguments.
pub const KEYBOARD: &[&str] = &["-device", "virtio-keyboard-device,bus=virtio-mmio-bus.15"];

/// The Virtio tablet of the pointer's input service (the second instance of
/// services/virtio-input, `table/focus.rs`): the transport 13, address
/// 0xa001a00, INTID 61, on the page 0xa001000 with the keyboard's. The
/// monitor's `mouse_move` with absolute coordinates and `mouse_button` reach
/// it (`-display none`).
pub const TABLET: &[&str] = &["-device", "virtio-tablet-device,bus=virtio-mmio-bus.13"];

/// The Virtio tablet of the desk image (`table::desk`): the transport 6,
/// address 0xa000c00, INTID 54, on the page 0xa000000, which that image gives to
/// the tablet alone (it has no network card, whose transport 7 lies on the same
/// page), so the keyboard (transport 15) and the tablet both have a page to
/// map. The monitor's `mouse_move` is relative: the probe uses QMP's
/// `input-send-event`.
pub const DESK_TABLET: &[&str] = &["-device", "virtio-tablet-device,bus=virtio-mmio-bus.6"];

/// The disk of a run (services/virtio-blk): a modern virtio-blk-pci at
/// device 1 of bus 0, where `virtio_pci::qemu::DISK` expects it, over the
/// raw file `image`. No legacy interface and no MSI-X (`vectors=0`), so the
/// function has the one BAR 4 and raises INTx. The write cache is on
/// (`cache=writeback`) and a FLUSH reaches the host file; `unsafe` would
/// swallow it. Errors go to the guest (`werror`, `rerror`) where QEMU would
/// stop the machine on a full host disk. With `faults`, the drive goes
/// through `blkdebug` with that rules file, and writes after the first wait
/// a second (THROTTLE).
pub fn store(image: &Path, faults: Option<&Path>) -> Vec<String> {
    store_cached(image, faults, "writeback")
}

/// The SD card of a run: a standard SD host controller at device 3 with a card over `image`,
/// whose size is a power of two above 2 GiB (below, QEMU's card takes byte addresses).
pub fn sd_card(image: &Path) -> Vec<String> {
    [
        "-drive",
        &format!(
            "if=none,id=sd,format=raw,file={},cache=writeback",
            option_path(image)
        ),
        "-device",
        "sdhci-pci,bus=pcie.0,addr=0x3",
        "-device",
        "sd-card,drive=sd",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// The disk of a run whose file is temporary and whose data nobody keeps (the frame image's):
/// `store` with `cache=unsafe`, so that a FLUSH of the guest never reaches the host's disk and
/// the host's `fsync` cannot stall QEMU's loop in the middle of a frame.
pub fn store_unsafe(image: &Path) -> Vec<String> {
    store_cached(image, None, "unsafe")
}

fn store_cached(image: &Path, faults: Option<&Path>, cache: &str) -> Vec<String> {
    let image = option_path(image);
    let (drive, mut out) = match faults {
        None => (
            format!(
                "if=none,id=store,format=raw,file={image},cache={cache},werror=report,rerror=report"
            ),
            Vec::new(),
        ),
        Some(rules) => (
            format!(
                "if=none,id=store,driver=throttle,throttle-group=slow,file.driver=raw,file.file.driver=blkdebug,file.file.config={},file.file.image.filename={image},cache={cache},werror=report,rerror=report",
                option_path(rules)
            ),
            vec!["-object".to_owned(), THROTTLE.to_owned()],
        ),
    };
    out.extend(
        [
            "-drive",
            &drive,
            "-device",
            "virtio-blk-pci,drive=store,bus=pcie.0,addr=0x1,disable-legacy=on,disable-modern=off,vectors=0,num-queues=1,serial=stafeto-store",
        ]
        .iter()
        .map(|s| s.to_string()),
    );
    out
}

/// The group the drive with injected faults is throttled by: a write after
/// the first waits a second, so that a request is with the device for a
/// time the guest can count on.
const THROTTLE: &str = "throttle-group,id=slow,x-iops-write=1,x-iops-write-max=1";

/// A path inside an option of QEMU, whose parser takes a comma as the end
/// of a value unless it is doubled.
fn option_path(path: &Path) -> String {
    path.display().to_string().replace(',', ",,")
}

/// The file of a disk: a sparse file of `bytes` zeros, made when it is
/// missing or when `fresh` asks for a new one. An existing file of another
/// length is an error, so that a disk with data on it is never cut or
/// grown.
pub fn store_file(path: &Path, bytes: u64, fresh: bool) -> Result<(), String> {
    if path.exists() && !fresh {
        let have = std::fs::metadata(path)
            .map_err(|e| format!("{}: {e}", path.display()))?
            .len();
        if have != bytes {
            return Err(format!(
                "{} is {have} bytes, {bytes} expected; --fresh-store makes a new one",
                path.display()
            ));
        }
        return Ok(());
    }
    let file = std::fs::File::create(path).map_err(|e| format!("{}: {e}", path.display()))?;
    file.set_len(bytes)
        .map_err(|e| format!("{}: {e}", path.display()))
}

pub fn args(m: &Machine, kernel: &Path, boot_image: Option<&Path>) -> Vec<String> {
    let mut a: Vec<String> = [
        "-machine", m.machine, "-accel", m.accel, "-cpu", m.cpu, "-m", m.memory,
    ]
    .iter()
    .chain(ENTROPY)
    .chain(NO_NIC)
    .chain(&["-kernel"])
    .map(|s| s.to_string())
    .collect();
    a.push(kernel.display().to_string());
    if let Some(b) = boot_image {
        a.push("-initrd".into());
        a.push(b.display().to_string());
    }
    // `wcet coverage` traces the kernel that runs (xtask/src/wcet.rs).
    a.extend(crate::wcet::plugin_args(m.accel, kernel));
    a
}

thread_local! {
    /// The CPUs the machines this thread starts get (`on_cpus`), 0 for the
    /// default.
    static CPUS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Runs `f` with every machine that this thread starts given `n` CPUs: the
/// jobs of `ci` run on threads of their own, and one of them goes on four
/// CPUs while the next stays on one.
pub fn on_cpus<T>(n: usize, f: impl FnOnce() -> T) -> T {
    let before = CPUS.replace(n);
    let result = f();
    CPUS.set(before);
    result
}

/// The CPUs the machines this thread starts get: `on_cpus`, else
/// STAFETO_SMP, else 1.
pub fn cpus() -> usize {
    match CPUS.get() {
        0 => std::env::var("STAFETO_SMP")
            .ok()
            .and_then(|n| n.parse().ok())
            .unwrap_or(1),
        own => own,
    }
}

pub fn command(m: &Machine, kernel: &Path, boot_image: Option<&Path>) -> Command {
    let mut c = Command::new("qemu-system-aarch64");
    c.args(args(m, kernel, boot_image));
    if let Some(image) = boot_image {
        crate::armed::keep_off(&mut c, image);
    }
    // STAFETO_SMP=N runs any probe on N CPUs (the later `-smp` of a probe
    // that sets its own wins), to find what a stage of SMP breaks; `on_cpus`
    // does it for the jobs of one thread.
    let own = CPUS.get();
    if own > 0 {
        c.args(["-smp", &own.to_string()]);
    } else if let Some(n) = std::env::var("STAFETO_SMP")
        .ok()
        .filter(|n| n.parse::<u32>().is_ok())
    {
        c.args(["-smp", &n]);
    }
    c
}

#[derive(Debug, Clone)]
pub struct Outcome {
    pub lines: Vec<String>,
    pub status: Option<ExitStatus>,
    pub timed_out: bool,
    pub stopped_on_marker: bool,
    /// The pieces of tagged lines (lib/console-line) that came on the wire:
    /// the kernel writes none, and the driver puts them back whole.
    pub tagged: usize,
}

/// What a run's child reads on its stdin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Input {
    /// /dev/null: with `-serial stdio` QEMU puts a terminal on its stdin
    /// into raw mode, and a killed QEMU cannot restore it.
    Null,
    /// A pipe that `Run::send` writes to: QEMU hands its bytes to the
    /// PL011 as the FIFO has room, and the end of the pipe does not stop
    /// it.
    Pipe,
}

/// The bytes a run printed so far, as they came, and where the next
/// search starts: a search looks only after the text the last one found,
/// so an answer is not taken from the echo of its command or from what
/// came before.
#[derive(Clone, Debug)]
pub struct Transcript {
    bytes: Vec<u8>,
    from: usize,
    /// The text the last `find` did not meet and where the next one for it goes on: a screen
    /// that a program draws has no newline and grows to hundreds of kilobytes, and a wait asks
    /// again at every piece of it.
    missed: Option<(Vec<u8>, usize)>,
    /// `line_end` has looked for a newline in the bytes before this place.
    lines_to: usize,
    /// The bytes the two searches looked at.
    #[cfg(test)]
    looked: usize,
}

impl Transcript {
    pub fn new(bytes: &[u8]) -> Transcript {
        Transcript {
            bytes: bytes.to_vec(),
            from: 0,
            missed: None,
            lines_to: 0,
            #[cfg(test)]
            looked: 0,
        }
    }

    fn extend(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
    }

    /// Whether `what` comes after the last text found; the next search
    /// starts after it. A prompt, which no newline ends, is found too.
    pub fn find(&mut self, what: &str) -> bool {
        let what = what.as_bytes();
        let start = match &self.missed {
            Some((missed, to)) if missed == what => self.from.max(*to),
            _ => self.from,
        };
        let found = self.bytes[start..]
            .windows(what.len().max(1))
            .position(|w| w == what);
        #[cfg(test)]
        {
            self.looked += found.unwrap_or(self.bytes.len() - start);
        }
        if let Some(at) = found {
            self.from = start + at + what.len();
            self.missed = None;
        } else {
            // The text may have begun in the last bytes.
            let to = (self.bytes.len() + 1).saturating_sub(what.len().max(1));
            self.missed = Some((what.to_vec(), to.max(start)));
        }
        found.is_some()
    }

    /// Where the newline of the line that starts at `start` is, once it came. Each byte is
    /// looked at once: the caller asks for the lines in their order.
    fn line_end(&mut self, start: usize) -> Option<usize> {
        let from = self.lines_to.max(start);
        let found = self.bytes[from..].iter().position(|&b| b == b'\n');
        #[cfg(test)]
        {
            self.looked += found.unwrap_or(self.bytes.len() - from);
        }
        self.lines_to = found.map_or(self.bytes.len(), |at| from + at + 1);
        found.map(|at| from + at)
    }

    /// Whether the bytes `what` came anywhere, before the last text found
    /// too; the next search starts where it did.
    pub fn seen(&self, what: &[u8]) -> bool {
        self.bytes.windows(what.len().max(1)).any(|w| w == what)
    }

    /// The first whole line that `wanted` takes, a CR before its LF cut,
    /// among those that start after the last text found; the next search
    /// starts after its LF.
    #[cfg(test)]
    pub fn find_line(&mut self, wanted: impl Fn(&str) -> bool) -> Option<String> {
        self.find_line_resuming(wanted, &mut 0, &mut Rejoin::default())
    }

    /// `find_line` for a wait that asks again and again with the one `wanted`: `seen` is where
    /// the lines it took a look at already end (0 to begin with), so that each ask reads only
    /// the lines that came since.
    fn find_line_resuming(
        &mut self,
        wanted: impl Fn(&str) -> bool,
        seen: &mut usize,
        rejoin: &mut Rejoin,
    ) -> Option<String> {
        let mut start = self.from;
        if start > 0 && self.bytes[start - 1] != b'\n' {
            start += self.bytes[start..].iter().position(|&b| b == b'\n')? + 1;
        }
        start = start.max(*seen);
        let mut complete = Vec::new();
        while let Some(len) = self.bytes[start..].iter().position(|&b| b == b'\n') {
            let bytes = &self.bytes[start..start + len];
            let line = String::from_utf8_lossy(bytes.strip_suffix(b"\r").unwrap_or(bytes));
            start += len + 1;
            rejoin.push(line.into_owned(), &mut complete);
            if let Some(line) = complete.pop().filter(|l| wanted(l)) {
                self.from = start;
                return Some(line);
            }
        }
        *seen = start;
        None
    }

    /// The lines so far, a CR before each LF cut; the last too, when no
    /// LF ended it yet.
    pub fn lines(&self) -> Vec<String> {
        let mut lines: Vec<String> = self
            .bytes
            .split(|&b| b == b'\n')
            .map(|l| String::from_utf8_lossy(l.strip_suffix(b"\r").unwrap_or(l)).into_owned())
            .collect();
        if lines.last().is_some_and(String::is_empty) {
            lines.pop();
        }
        lines
    }
}

/// What came of a wait for output.
enum Wait {
    Came,
    Deadline,
    /// The reader ended: the child closed its stdout.
    Ended,
}

/// How a run ended.
enum End {
    /// Its child exited, with this status.
    Exited(ExitStatus),
    TimedOut,
    /// Stopped on the line of this place.
    Marker(usize),
    /// Stopped by the caller.
    Stopped,
}

/// How long a machine with an SD card says nothing before xtask wakes its QEMU.
const WAKE_AFTER: Duration = Duration::from_secs(5);
/// The connects one run gets at most.
const WAKES: u32 = if cfg!(feature = "break-wake-once") {
    1
} else {
    5
};

/// The connects of the runs of this process after which a silent guest went on.
static WOKEN: AtomicU32 = AtomicU32::new(0);

/// How many runs of this process went on only after a connect to QEMU's monitor (`Watch`).
pub fn woken() -> u32 {
    WOKEN.load(Ordering::Relaxed)
}

/// QEMU can miss the wake-up of its main loop: a timer of the guest is armed and QEMU sleeps
/// past it until a descriptor of its own becomes ready. Seen with the SD card (QEMU 11.1.2):
/// in traces of two hung runs the guest armed its virtual timer under 2 ms ahead, read the card,
/// and the interrupt of the timer came 16 s later, at a connect to the monitor. The cause inside
/// QEMU is our reading of its source and has no proof: the emulation of the card reads its file
/// synchronously in the thread of a CPU, and the event loop that the read runs takes the wake-up.
///
/// So a run on a machine with an SD card, and no other, gets a monitor of its own, and after
/// `WAKE_AFTER` with no output xtask connects to it, and again after each further `WAKE_AFTER`
/// of silence, at most `WAKES` times in a run, each told with its number. The connect sends the
/// guest nothing: QEMU looks at its timers again. A guest that goes on within `WAKE_AFTER` of a
/// connect is told and counted; a guest that stays silent, as one that lost a timer or an
/// interrupt, gets no help from any number of connects and fails its run at the run's own limit.
/// One connect was not enough: a run fell silent a second time after a wake (no trace of it,
/// #1740).
///
/// The UEFI rows write their variables to flash, which QEMU does synchronously too. No hang was
/// traced there and they are not watched: trace a silent run of theirs first
/// (`-trace 'arm_gt_*'`, then a connect to the monitor).
struct Watch {
    socket: PathBuf,
    after: Duration,
    heard: Instant,
    /// The connect that no output has followed yet, and the connects of the run.
    connected: Option<Instant>,
    connects: u32,
    count: &'static AtomicU32,
    /// QEMU's trace of the generic timer, kept when the run slept or ended silent, and whether a
    /// connect has woken it.
    trace: Option<PathBuf>,
    woke: bool,
}

impl Watch {
    fn new(socket: PathBuf, after: Duration, count: &'static AtomicU32) -> Watch {
        Watch {
            socket,
            after,
            heard: Instant::now(),
            connected: None,
            connects: 0,
            count,
            trace: None,
            woke: false,
        }
    }

    /// Has QEMU write its events of the generic timer to `file`: the last writes of the timer
    /// before a silence tell a timer that QEMU missed from one that the guest never set. A command
    /// with a log file of its own keeps that one and gets no trace.
    fn traced(mut self, cmd: &mut Command, file: PathBuf) -> Watch {
        if cmd.get_args().all(|a| a != "-D") {
            cmd.args(["-trace", "enable=arm_gt_*", "-D"]).arg(&file);
            self.trace = Some(file);
        }
        self
    }

    /// Whether the machine of `cmd` has an SD card.
    fn wanted(cmd: &Command) -> bool {
        cmd.get_args()
            .any(|a| a.to_string_lossy().starts_with("sd-card"))
    }

    /// The time left until the next connect; none once the run had them all.
    fn due(&self, now: Instant) -> Option<Duration> {
        (self.connects < WAKES).then(|| {
            let silent_since = self.connected.unwrap_or(self.heard);
            (silent_since + self.after).saturating_duration_since(now)
        })
    }

    fn connect(&mut self) {
        self.connected = Some(Instant::now());
        self.connects += 1;
        #[cfg(feature = "break-wake-counts-connects")]
        self.count.fetch_add(1, Ordering::Relaxed);
        match UnixStream::connect(&self.socket) {
            Ok(_) => println!(
                "qemu: no output for {} ms, connect {} of at most {WAKES} to its monitor",
                self.after.as_millis(),
                self.connects
            ),
            Err(e) => println!("qemu: no connect to the monitor of a silent run: {e}"),
        }
    }

    /// Output came.
    fn hear(&mut self) {
        self.heard = Instant::now();
        let Some(connected) = self.connected.take() else {
            return;
        };
        let late = self.heard - connected;
        if late <= self.after {
            self.woke = true;
            self.count.fetch_add(1, Ordering::Relaxed);
            println!(
                "qemu: the main loop slept past a timer, woken: output {} ms after the connect",
                late.as_millis()
            );
        }
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket);
        let Some(trace) = &self.trace else {
            return;
        };
        if self.woke || self.connected.is_some() {
            println!("qemu: the trace of the timer is at {}", trace.display());
        } else {
            let _ = std::fs::remove_file(trace);
        }
    }
}

/// A running child, QEMU as a rule, whose stdout a thread reads in pieces
/// of bytes as they come: `expect` waits for a text, a prompt with no
/// newline among them, and `send` types a line; each line that ends is
/// echoed with no CR; `stop` is the one way to end it (spec 14).
pub struct Run {
    /// The probe holds a CPU: a wake that CPU was to post is lost with it.
    wakes_lost: bool,
    child: Child,
    stdin: Option<ChildStdin>,
    reader: Option<JoinHandle<()>>,
    /// The reader of the child's stderr when this thread keeps its
    /// output (out.rs): its text joins the job's output at the end.
    errors: Option<JoinHandle<String>>,
    pieces: mpsc::Receiver<Vec<u8>>,
    /// The reader sets it as it ends: the test of `stop` looks at it.
    #[cfg(test)]
    ended: Arc<AtomicBool>,
    transcript: Transcript,
    /// Puts back the lines the kernel wrote in tagged pieces.
    untag: crate::untag::Untag,
    /// The lines that ended so far, a CR before the LF cut, and where the
    /// line that has not ended starts.
    lines: Vec<String>,
    line_start: usize,
    /// Puts back the lines that another writer cut into (`Rejoin`): `lines` holds the result.
    rejoin: Rejoin,
    echo: Box<dyn FnMut(&str)>,
    /// The wake of a QEMU with an SD card, on a silent run.
    watch: Option<Watch>,
    /// The times of a run of QEMU, printed when the run is dropped, however it ends.
    _clock: Option<Clock>,
    /// The command, for the new boot after a time-out of the firmware (`loader_watch`).
    cmd: Command,
    loader: Loader,
    /// Where the one new boot of the process is given out.
    new_boot: &'static std::sync::OnceLock<String>,
    /// The new boots of this run: a wait that keeps a place in the transcript starts over when
    /// it changes.
    boots: u32,
    began: Instant,
}

/// The wall and CPU time of one run of QEMU: one line on the output of the job that dropped it,
/// `== qemu: wall 12.3 s cpu 8.1 s`. The CPU time is that of all the threads of the process, read
/// from /proc a few times a second; on a host without /proc it is `-`.
struct Clock {
    began: Instant,
    ticks: Arc<AtomicU64>,
    over: Arc<std::sync::atomic::AtomicBool>,
    sampler: Option<JoinHandle<()>>,
    pid: u32,
    /// What the host said of QEMU's threads in the last `HOST_WINDOW`, the oldest first.
    host: Arc<std::sync::Mutex<std::collections::VecDeque<Host>>>,
    /// What the host said of the whole run.
    totals: Arc<std::sync::Mutex<Totals>>,
}

/// What every thread of a QEMU has run and has waited for a CPU up to the last look (ns), and
/// the steal of the first look and of the last (hundredths of a second).
#[derive(Default)]
struct Totals {
    threads: std::collections::BTreeMap<u32, (u64, u64)>,
    steal: Option<(u64, u64)>,
}

impl Totals {
    fn add(&mut self, look: &Host) {
        for t in &look.threads {
            self.threads.insert(t.tid, (t.ran_ns, t.waited_ns));
        }
        let first = self.steal.map_or(look.steal, |(first, _)| first);
        self.steal = Some((first, look.steal));
    }

    fn used(&self) -> Option<HostUse> {
        let (first, last) = self.steal?;
        let (ran, waited) = self
            .threads
            .values()
            .fold((0, 0), |(ran, waited), t| (ran + t.0, waited + t.1));
        Some(HostUse {
            ran_ms: ran / 1_000_000,
            waited_ms: waited / 1_000_000,
            steal_ms: last.saturating_sub(first) * 10,
        })
    }
}

/// What the host gave a run of QEMU: the time its threads ran, the time they were ready and
/// waited for a CPU of the host, and the time the host's hypervisor took from all CPUs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostUse {
    pub ran_ms: u64,
    pub waited_ms: u64,
    pub steal_ms: u64,
}

impl HostUse {
    /// Whether the host held QEMU back: its waits and the steal are over a twentieth of what it
    /// ran. The figures cover every thread of QEMU over the whole run, boot and all, so a wait
    /// that fell on the timed rounds alone shows as a smaller share; quiet runs stay under 3 %.
    /// A guest that leaves a CPU of its own idle waits for nothing on the host, so a loss of
    /// speed inside the guest does not look like this.
    pub fn starved(&self) -> bool {
        (self.waited_ms + self.steal_ms) * 20 > self.ran_ms
    }
}

/// How far back the line of the host looks: the guest's line of a silent service comes at most
/// a few seconds after its CPUs stood.
const HOST_WINDOW: Duration = Duration::from_secs(3);

/// One look at the host for a QEMU: what each of its threads has run and has waited for a CPU
/// (`/proc/PID/task/TID/schedstat`, ns), and the time the host's hypervisor took from all CPUs
/// (`steal` of `/proc/stat`, hundredths of a second).
struct Host {
    at: Instant,
    steal: u64,
    threads: Vec<HostThread>,
}

struct HostThread {
    tid: u32,
    name: String,
    ran_ns: u64,
    waited_ns: u64,
}

/// A look at the host; None where `/proc` says nothing of the process.
fn look(pid: u32) -> Option<Host> {
    let mut threads = Vec::new();
    for task in std::fs::read_dir(format!("/proc/{pid}/task"))
        .ok()?
        .flatten()
    {
        let Ok(tid) = task.file_name().to_string_lossy().parse() else {
            continue;
        };
        let read = |file: &str| std::fs::read_to_string(task.path().join(file)).ok();
        let Some((ran_ns, waited_ns)) = read("schedstat").and_then(|s| schedstat(&s)) else {
            continue;
        };
        threads.push(HostThread {
            tid,
            name: read("comm").unwrap_or_default().trim().to_owned(),
            ran_ns,
            waited_ns,
        });
    }
    let steal = std::fs::read_to_string("/proc/stat")
        .ok()
        .and_then(|s| steal_ticks(&s))
        .unwrap_or(0);
    Some(Host {
        at: Instant::now(),
        steal,
        threads,
    })
}

/// The first two numbers of a `schedstat`: the time run and the time waited on a run queue.
fn schedstat(text: &str) -> Option<(u64, u64)> {
    let mut words = text.split_whitespace();
    Some((words.next()?.parse().ok()?, words.next()?.parse().ok()?))
}

/// The eighth number of the line of all CPUs of `/proc/stat`.
fn steal_ticks(text: &str) -> Option<u64> {
    let line = text.lines().find(|l| l.starts_with("cpu "))?;
    line.split_whitespace().nth(8)?.parse().ok()
}

/// A thread that reads a child's standard output in pieces as they come.
fn read_pieces(
    mut stdout: ChildStdout,
    #[cfg(test)] done: Arc<AtomicBool>,
) -> (JoinHandle<()>, mpsc::Receiver<Vec<u8>>) {
    let (tx, pieces) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut buf = [0; 4096];
        // A read error ends the output as its end does.
        while let Ok(n @ 1..) = stdout.read(&mut buf) {
            if tx.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
        #[cfg(test)]
        done.store(true, Ordering::Release);
    });
    (reader, pieces)
}

/// A thread that keeps a child's standard error.
fn read_errors(mut stderr: ChildStderr) -> JoinHandle<String> {
    std::thread::spawn(move || {
        let mut text = Vec::new();
        let _ = stderr.read_to_end(&mut text);
        String::from_utf8_lossy(&text).into_owned()
    })
}

/// The line that tells a stall of the host from one of the guest: what each thread of QEMU that
/// was busy in the span from `old` to `new` ran and waited for a CPU, and the steal.
fn host_line(old: &Host, new: &Host) -> String {
    const MS: u64 = 1_000_000;
    let mut line = format!(
        "xtask: the host in the {} ms before the line above, for QEMU's threads:",
        new.at.duration_since(old.at).as_millis()
    );
    for t in &new.threads {
        let (ran, waited) = old
            .threads
            .iter()
            .find(|o| o.tid == t.tid)
            .map_or((0, 0), |o| (o.ran_ns, o.waited_ns));
        let (ran, waited) = (
            t.ran_ns.saturating_sub(ran) / MS,
            t.waited_ns.saturating_sub(waited) / MS,
        );
        if ran + waited >= 100 {
            line += &format!(" {} ran {ran} ms waited {waited} ms;", t.name);
        }
    }
    line + &format!(" steal {} ms", new.steal.saturating_sub(old.steal) * 10)
}

impl Clock {
    fn start(pid: u32) -> Clock {
        let ticks = Arc::new(AtomicU64::new(0));
        let over = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (seen, stop) = (Arc::clone(&ticks), Arc::clone(&over));
        let host = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new()));
        let looks = Arc::clone(&host);
        let totals = Arc::new(std::sync::Mutex::new(Totals::default()));
        let sums = Arc::clone(&totals);
        let sampler = std::thread::spawn(move || {
            let path = format!("/proc/{pid}/stat");
            loop {
                // A process that ended and was not waited for still has its file.
                if let Some(now) = std::fs::read_to_string(&path)
                    .ok()
                    .and_then(|s| cpu_ticks(&s))
                {
                    seen.fetch_max(now, Ordering::Relaxed);
                }
                let new = look(pid);
                if let (Some(new), Ok(mut sums)) = (&new, sums.lock()) {
                    sums.add(new);
                }
                if let (Some(new), Ok(mut looks)) = (new, looks.lock()) {
                    // The oldest one kept is the last that is a whole window old.
                    while looks
                        .get(1)
                        .is_some_and(|h: &Host| new.at.duration_since(h.at) >= HOST_WINDOW)
                    {
                        looks.pop_front();
                    }
                    looks.push_back(new);
                }
                if stop.load(Ordering::Acquire) {
                    break;
                }
                std::thread::park_timeout(Duration::from_millis(200));
            }
        });
        Clock {
            began: Instant::now(),
            ticks,
            over,
            sampler: Some(sampler),
            pid,
            host,
            totals,
        }
    }

    /// Prints the line of the host (`host_line`), where the host tells it.
    fn print_host(&self) {
        let (Some(new), Ok(looks)) = (look(self.pid), self.host.lock()) else {
            return;
        };
        if let Some(old) = looks.front() {
            println!("{}", host_line(old, &new));
        }
    }
}

impl Drop for Clock {
    fn drop(&mut self) {
        let wall = self.began.elapsed().as_secs_f64();
        self.over.store(true, Ordering::Release);
        if let Some(sampler) = self.sampler.take() {
            sampler.thread().unpark();
            let _ = sampler.join();
        }
        println!("{}", times_line(wall, self.ticks.load(Ordering::Relaxed)));
    }
}

/// What init's line of a silent service holds.
const SILENT_LINE: &str = " silent service at ";

#[cfg(test)]
mod host_tests {
    use super::*;

    #[test]
    fn a_host_that_keeps_the_threads_waiting_is_seen() {
        let thread = |tid, ran_ms: u64, waited_ms: u64| HostThread {
            tid,
            name: String::new(),
            ran_ns: ran_ms * 1_000_000,
            waited_ns: waited_ms * 1_000_000,
        };
        let look = |steal, threads| Host {
            at: Instant::now(),
            steal,
            threads,
        };
        let mut totals = Totals::default();
        assert_eq!(totals.used(), None);
        totals.add(&look(4, vec![thread(1, 100, 0), thread(2, 100, 0)]));
        // A thread that ended keeps its last figures.
        totals.add(&look(4, vec![thread(1, 2_000, 40)]));
        let quiet = totals.used().unwrap();
        assert_eq!(
            (quiet.ran_ms, quiet.waited_ms, quiet.steal_ms),
            (2_100, 40, 0)
        );
        assert!(!quiet.starved());
        totals.add(&look(4, vec![thread(2, 1_000, 900)]));
        assert!(totals.used().unwrap().starved());
        let taken = HostUse {
            ran_ms: 1_000,
            waited_ms: 0,
            steal_ms: 200,
        };
        assert!(taken.starved());
    }

    #[test]
    fn the_line_of_the_host_tells_what_each_busy_thread_ran_and_waited() {
        assert_eq!(schedstat("15 7 3\n"), Some((15, 7)));
        assert_eq!(steal_ticks("cpu  1 2 3 4 5 6 7 8 0 0\ncpu0 1 2\n"), Some(8));
        let at = Instant::now();
        let thread = |tid, name: &str, ran_ms: u64, waited_ms: u64| HostThread {
            tid,
            name: name.to_owned(),
            ran_ns: ran_ms * 1_000_000,
            waited_ns: waited_ms * 1_000_000,
        };
        let old = Host {
            at,
            steal: 4,
            threads: vec![thread(1, "CPU 0/TCG", 1_000, 10), thread(2, "idle", 5, 5)],
        };
        let new = Host {
            at: at + Duration::from_millis(3_000),
            steal: 9,
            threads: vec![
                thread(1, "CPU 0/TCG", 1_400, 2_410),
                thread(2, "idle", 6, 5),
            ],
        };
        assert_eq!(
            host_line(&old, &new),
            "xtask: the host in the 3000 ms before the line above, for QEMU's threads: \
             CPU 0/TCG ran 400 ms waited 2400 ms; steal 50 ms"
        );
    }
}

fn times_line(wall: f64, ticks: u64) -> String {
    // /proc counts in hundredths of a second on every architecture Linux builds for here.
    let cpu = match ticks {
        0 => "-".to_owned(),
        n => format!("{:.1}", n as f64 / 100.0),
    };
    format!("== qemu: wall {wall:.1} s cpu {cpu} s")
}

/// The user and system time in a line of /proc/PID/stat, in ticks. The name of the program,
/// in parentheses, may hold spaces, so the fields are counted after the last `)`.
fn cpu_ticks(stat: &str) -> Option<u64> {
    let mut fields = stat.rsplit_once(')')?.1.split_whitespace();
    let user: u64 = fields.nth(11)?.parse().ok()?;
    let system: u64 = fields.next()?.parse().ok()?;
    Some(user + system)
}

/// A run that ends with no `stop`, as on an early `?` of a probe, takes its child with it: a
/// guest left alive holds its memory and its share of the processor long after xtask ended.
impl Drop for Run {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

impl Run {
    /// Starts `cmd` with `input` on its stdin; each line echoes on
    /// xtask's stdout.
    pub fn start(cmd: Command, input: Input) -> Result<Run, String> {
        let factor = wait_scale();
        if factor != 1 && !EXACT_WAITS.with(std::cell::Cell::get) {
            println!("wait scale: {factor}x on the hang guards of this run");
        }
        Run::start_with(cmd, input, Box::new(|line| println!("{line}")))
    }

    /// `start`, with each line echoed to `echo`.
    pub(crate) fn start_with(
        mut cmd: Command,
        input: Input,
        echo: Box<dyn FnMut(&str)>,
    ) -> Result<Run, String> {
        let qemu = cmd.get_program().to_string_lossy().contains("qemu-system");
        let watch = (qemu && Watch::wanted(&cmd)).then(|| {
            let id = crate::unique_id();
            let socket = std::env::temp_dir().join(format!("stafeto-wake-{id}.mon"));
            cmd.arg("-monitor")
                .arg(format!("unix:{},server=on,wait=off", socket.display()));
            let trace = crate::target_dir().join(format!("qemu-timer-{id}.log"));
            Watch::new(socket, WAKE_AFTER, &WOKEN).traced(&mut cmd, trace)
        });
        Run::spawn(cmd, input, echo, watch)
    }

    fn spawn(
        mut cmd: Command,
        input: Input,
        echo: Box<dyn FnMut(&str)>,
        watch: Option<Watch>,
    ) -> Result<Run, String> {
        let stdin = match input {
            Input::Null => Stdio::null(),
            Input::Pipe => Stdio::piped(),
        };
        let keep = crate::out::capturing();
        let qemu = cmd.get_program().to_string_lossy().contains("qemu-system");
        let mut child = cmd
            .stdin(stdin)
            .stdout(Stdio::piped())
            .stderr(if keep {
                Stdio::piped()
            } else {
                Stdio::inherit()
            })
            .spawn()
            .map_err(|e| format!("{cmd:?}: {e}"))?;
        let clock = qemu.then(|| Clock::start(child.id()));
        let errors = child.stderr.take().map(read_errors);
        #[cfg(test)]
        let ended = Arc::new(AtomicBool::new(false));
        let (reader, pieces) = read_pieces(
            child.stdout.take().expect("stdout is piped"),
            #[cfg(test)]
            Arc::clone(&ended),
        );
        Ok(Run {
            wakes_lost: false,
            stdin: child.stdin.take(),
            child,
            reader: Some(reader),
            errors,
            pieces,
            #[cfg(test)]
            ended,
            transcript: Transcript::new(&[]),
            untag: crate::untag::Untag::default(),
            lines: Vec::new(),
            line_start: 0,
            rejoin: Rejoin::default(),
            echo,
            watch,
            _clock: clock,
            cmd,
            loader: Loader::default(),
            new_boot: &loader_watch::NEW_BOOT,
            boots: 0,
            began: Instant::now(),
        })
    }

    /// Ends the machine of a boot whose firmware timed out and boots it again: the text of that
    /// boot, printed already, is left out of the transcript and of the lines a probe judges.
    fn boot_again(&mut self) -> Result<(), String> {
        let after = self.began.elapsed().as_secs_f64();
        if let Some(clock) = &self._clock {
            clock.print_host();
        }
        println!(
            "xtask: EFI-NEW-BOOT: the firmware's NVMe command timed out before the first line of the kernel ({FAILED_MARKER} {after:.1} s after the start of QEMU); the host's disk: {}; the one new boot of this run of xtask",
            loader_watch::host_disk()
        );
        let _ = self.child.kill();
        let _ = self.child.wait();
        drop(self.stdin.take());
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        if let Some(Ok(text)) = self.errors.take().map(JoinHandle::join) {
            crate::out::write(&text, true);
        }
        self.end_line();
        for line in &mut self.lines {
            *line = "xtask: a line of the boot that was made again".to_owned();
        }
        self.transcript = Transcript::new(&[]);
        self.line_start = 0;
        self.rejoin = Rejoin::default();
        self.boots += 1;
        let mut child = self
            .cmd
            .spawn()
            .map_err(|e| format!("{:?}: {e}", self.cmd))?;
        self._clock = self._clock.is_some().then(|| Clock::start(child.id()));
        self.errors = child.stderr.take().map(read_errors);
        let (reader, pieces) = read_pieces(
            child.stdout.take().expect("stdout is piped"),
            #[cfg(test)]
            Arc::clone(&self.ended),
        );
        (self.reader, self.pieces) = (Some(reader), pieces);
        self.stdin = child.stdin.take();
        self.child = child;
        self.began = Instant::now();
        Ok(())
    }

    /// Takes in a piece of output: the lines it ends are kept and echoed.
    fn take(&mut self, piece: &[u8]) {
        let piece = self.untag.feed(piece);
        self.transcript.extend(&piece);
        while let Some(end) = self.transcript.line_end(self.line_start) {
            let raw = &self.transcript.bytes[self.line_start..end];
            let line = String::from_utf8_lossy(raw.strip_suffix(b"\r").unwrap_or(raw));
            (self.echo)(&line);
            self.loader.line(&line);
            if line.contains(SILENT_LINE)
                && let Some(clock) = &self._clock
            {
                clock.print_host();
            }
            self.rejoin.push(line.into_owned(), &mut self.lines);
            self.line_start = end + 1;
        }
    }

    /// The line that no LF ended yet, if there are bytes of it: it ends
    /// with the output, and is kept and echoed.
    fn end_line(&mut self) {
        let rest = self.untag.finish();
        self.transcript.extend(&rest);
        let bytes = &self.transcript.bytes;
        if self.line_start < bytes.len() {
            let raw = &bytes[self.line_start..];
            let line = String::from_utf8_lossy(raw.strip_suffix(b"\r").unwrap_or(raw));
            (self.echo)(&line);
            self.loader.line(&line);
            self.rejoin.push(line.into_owned(), &mut self.lines);
            self.line_start = bytes.len();
        }
        self.rejoin.finish(&mut self.lines);
    }

    /// Waits for the next piece of output until `deadline`.
    fn wait(&mut self, deadline: Instant) -> Wait {
        // A reader that is slower than the output (a host busy with a flood) finds a piece
        // queued at every wait, and `recv_timeout` gives a queued piece whatever the time left:
        // without this check the deadline would never be seen.
        // A loader that failed has nothing more to say: the machine powers off or stays.
        let deadline = self.loader.failed().map_or(deadline, |at| {
            deadline.min(at + loader_watch::AFTER_FAILURE)
        });
        loop {
            let now = Instant::now();
            let left = deadline.saturating_duration_since(now);
            if left.is_zero() {
                return Wait::Deadline;
            }
            let due = self.watch.as_ref().and_then(|w| w.due(now));
            match self.pieces.recv_timeout(due.map_or(left, |d| d.min(left))) {
                Ok(piece) => {
                    if let Some(watch) = &mut self.watch {
                        watch.hear();
                    }
                    self.take(&piece);
                    if self.loader.take_new_boot(self.new_boot)
                        && let Err(e) = self.boot_again()
                    {
                        println!("xtask: the new boot did not start: {e}");
                        return Wait::Ended;
                    }
                    return Wait::Came;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => match &mut self.watch {
                    Some(watch) if due.is_some_and(|d| d < left) => watch.connect(),
                    _ => return Wait::Deadline,
                },
                Err(mpsc::RecvTimeoutError::Disconnected) => return Wait::Ended,
            }
        }
    }

    /// Waits up to `timeout` for `what` after the last text found
    /// (Transcript::find): an error that names it and the last lines when
    /// it did not come.
    pub fn expect(&mut self, what: &str, timeout: Duration) -> Result<(), String> {
        let deadline = Instant::now() + guard(timeout);
        while !self.transcript.find(what) {
            self.wait_on(deadline, &format!("{what:?}"))?;
        }
        Ok(())
    }

    /// Whether `what` comes within `timeout`, after the last text found: false when the time
    /// ran out with the output still open, an error when the output ended first.
    pub fn comes(&mut self, what: &str, timeout: Duration) -> Result<bool, String> {
        let deadline = Instant::now() + guard(timeout);
        while !self.transcript.find(what) {
            self.loader_gave_up(&format!("{what:?}"))?;
            match self.wait(deadline) {
                Wait::Deadline => return Ok(false),
                Wait::Came => {}
                Wait::Ended => {
                    return Err(format!(
                        "the output ended before {what:?}; last lines: {:?}",
                        tail(&self.transcript.lines())
                    ));
                }
            }
        }
        Ok(true)
    }

    /// Waits up to `timeout` for a whole line that `wanted` takes after the
    /// last text found (Transcript::find_line), which `what` names in the
    /// error when it did not come; gives the line.
    pub fn expect_line(
        &mut self,
        what: &str,
        wanted: impl Fn(&str) -> bool,
        timeout: Duration,
    ) -> Result<String, String> {
        let deadline = Instant::now() + guard(timeout);
        let mut seen = 0;
        let mut rejoin = Rejoin::default();
        let mut boots = self.boots;
        loop {
            if boots != self.boots {
                (seen, rejoin, boots) = (0, Rejoin::default(), self.boots);
            }
            if let Some(line) = self
                .transcript
                .find_line_resuming(&wanted, &mut seen, &mut rejoin)
            {
                return Ok(line);
            }
            self.wait_on(deadline, what)?;
        }
    }

    /// One wait of `expect` or `expect_line` for `what`; an error shows
    /// the last lines, the one no LF ended yet among them.
    fn wait_on(&mut self, deadline: Instant, what: &str) -> Result<(), String> {
        self.loader_gave_up(what)?;
        match self.wait(deadline) {
            Wait::Came => Ok(()),
            Wait::Deadline => Err(format!(
                "timed out waiting for {what}; last lines: {:?}",
                tail(&self.transcript.lines())
            )),
            Wait::Ended => Err(format!(
                "the output ended before {what}; last lines: {:?}",
                tail(&self.transcript.lines())
            )),
        }
    }

    /// An error when the EFI loader has said it failed: nothing that is waited for can come.
    fn loader_gave_up(&self, what: &str) -> Result<(), String> {
        match self.loader.failed() {
            None => Ok(()),
            Some(at) => Err(format!(
                "the EFI loader failed ({FAILED_MARKER}) {:.1} s after the start of QEMU, before {what}; the host's disk: {}; last lines: {:?}",
                at.duration_since(self.began).as_secs_f64(),
                loader_watch::host_disk(),
                tail(&self.transcript.lines())
            )),
        }
    }

    /// All the output so far as lines, the one that no LF ended yet (a screen
    /// that a program draws with cursor movements) included.
    pub fn text(&self) -> Vec<String> {
        self.transcript.lines()
    }

    /// The lines that ended so far, a CR before the LF cut.
    pub fn lines(&self) -> &[String] {
        &self.lines
    }

    /// Waits up to `timeout` for the whole line `line` anywhere in the
    /// output (or its end, where another program's text came into the line
    /// before it: two programs write to the one UART), before the last text
    /// found too; the next search still starts where it did.
    pub fn expect_seen(&mut self, line: &str, timeout: Duration) -> Result<(), String> {
        let deadline = Instant::now() + guard(timeout);
        while !self.lines.iter().any(|l| ends_in(l, line)) {
            self.wait_on(deadline, &format!("{line:?} anywhere"))?;
        }
        Ok(())
    }

    /// Waits up to `timeout` until the whole line `line` has come `times`
    /// times in all the output so far, one that came in the middle of another
    /// program's line included (`unglued`): for an effect of a service that
    /// follows the end of the program that caused it, such as the clearing
    /// of a screen in portions.
    pub fn expect_times(
        &mut self,
        line: &str,
        times: usize,
        timeout: Duration,
    ) -> Result<(), String> {
        let deadline = Instant::now() + guard(timeout);
        while unglued(&self.lines, line)
            .iter()
            .filter(|l| l.as_str() == line)
            .count()
            < times
        {
            self.wait_on(deadline, &format!("{line:?} {times} times"))?;
        }
        Ok(())
    }

    /// Types `line` and a CR, as Enter sends it, into the pipe of the
    /// child's stdin.
    pub fn send(&mut self, line: &str) -> Result<(), String> {
        let stdin = self
            .stdin
            .as_mut()
            .ok_or("the run has no pipe on its stdin")?;
        stdin
            .write_all(format!("{line}\r").as_bytes())
            .and_then(|()| stdin.flush())
            .map_err(|e| format!("typing {line:?}: {e}"))
    }

    /// Waits up to `timeout` for the bytes `what` anywhere in the output,
    /// as they are: the output of a client may come before a line of the
    /// kernel's log that was found already.
    pub fn expect_bytes(&mut self, what: &[u8], timeout: Duration) -> Result<(), String> {
        let deadline = Instant::now() + guard(timeout);
        while !self.transcript.seen(what) {
            self.wait_on(
                deadline,
                &format!("{:?} anywhere", String::from_utf8_lossy(what)),
            )?;
        }
        Ok(())
    }

    /// Types `bytes` as they are, with no Enter after them.
    pub fn type_raw(&mut self, bytes: &[u8]) -> Result<(), String> {
        let stdin = self
            .stdin
            .as_mut()
            .ok_or("the run has no pipe on its stdin")?;
        stdin
            .write_all(bytes)
            .and_then(|()| stdin.flush())
            .map_err(|e| format!("typing {bytes:?}: {e}"))
    }

    /// Waits up to `timeout` for the child to exit by itself (a machine that powers itself
    /// off), then ends the run: the outcome has the child's status, or `timed_out` when it
    /// still ran at the deadline.
    pub fn exit_within(mut self, timeout: Duration) -> Outcome {
        let deadline = Instant::now() + guard(timeout);
        loop {
            match self.wait(deadline) {
                Wait::Came => {}
                Wait::Deadline => return self.end(End::TimedOut),
                Wait::Ended if self.line_start < self.transcript.bytes.len() => self.end_line(),
                Wait::Ended => break,
            }
        }
        loop {
            if let Ok(Some(status)) = self.child.try_wait() {
                return self.end(End::Exited(status));
            }
            if Instant::now() >= deadline {
                return self.end(End::TimedOut);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// A probe that holds a CPU for ever says so: the missed wakes of the console's driver
    /// fail no run then.
    pub fn expect_lost_wakes(&mut self) {
        self.wakes_lost = true;
    }

    /// What the host gave this run up to now; `None` on a host without /proc.
    pub fn host_use(&self) -> Option<HostUse> {
        let clock = self._clock.as_ref()?;
        let mut totals = clock.totals.lock().ok()?;
        if let Some(now) = look(clock.pid) {
            totals.add(&now);
        }
        totals.used()
    }

    /// Stops the run: its child is killed unless it exited, and the reader
    /// ends with the output and is joined; gives the lines.
    pub fn stop(self) -> Outcome {
        self.end(End::Stopped)
    }

    /// The one way a run ends: the child, unless it `Exited`, is killed and
    /// waited for; its stdin closes; the reader ends with the child's
    /// output and is joined; the output it read is taken in. A run stopped
    /// on a marker keeps its lines up to the marker's.
    fn end(mut self, end: End) -> Outcome {
        let status = match end {
            End::Exited(status) => Some(status),
            _ => {
                let _ = self.child.kill();
                let _ = self.child.wait();
                None
            }
        };
        drop(self.stdin.take());
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        if let Some(Ok(text)) = self.errors.take().map(JoinHandle::join) {
            crate::out::write(&text, true);
        }
        while let Ok(piece) = self.pieces.try_recv() {
            self.take(&piece);
        }
        self.end_line();
        // The lines as `take` kept them: the lines that a service or init printed inside another
        // line are back out of it (`Rejoin`), the line they cut whole.
        let mut lines = std::mem::take(&mut self.lines);
        if let End::Marker(at) = end {
            lines.truncate(at + 1);
        }
        // Every run of every image with layers: a layer the file service
        // left out (a path taken, a table it refuses) fails the probe whatever
        // the probe asked of the machine.
        if let Some(line) = lines
            .iter()
            .find(|l| l.contains("ramfs: layer ") && l.contains("not attached"))
        {
            panic!("a layer of the image was not attached: {line}");
        }
        // Every run of every image: a service whose budget the kernel refused serves with none
        // (the console driver at its free level), and nothing else would notice.
        if let Some(refused) = refused_budget(&lines) {
            panic!("{refused}");
        }
        // Every run of every image: the console's driver found records its safety tick
        // should not have, so the kernel's notification of a record was missed (spec 9).
        if !self.wakes_lost
            && let Some(missed) = missed_log_wake(&lines)
        {
            panic!("{missed}");
        }
        // The console volume of the step tables, as a number the log shows.
        if let Some(warning) = table_volume_warning(&lines) {
            println!("{warning}");
        }
        // What the decoder found wrong with the pieces (lines that never got their last piece,
        // pieces with no beginning) goes into the lines after the truncation at the marker, in
        // front of the last line, so that a line that stopped the run stays the last. A run
        // stopped at its marker can leave a line open legitimately; the report is no failure.
        let at = lines.len().saturating_sub(1);
        lines.splice(at..at, self.untag.report().iter().cloned());
        Outcome {
            lines,
            status,
            timed_out: matches!(end, End::TimedOut),
            stopped_on_marker: matches!(end, End::Marker(_)),
            tagged: self.untag.pieces(),
        }
    }
}

/// The most `service table:` lines a run holds before a warning names their number: the console
/// is slow, and a run that prints many of them can starve a service of its time.
const TABLE_LINES_WARN: usize = 600;

/// The warning for a run with more than `TABLE_LINES_WARN` lines of `service table:`.
fn table_volume_warning(lines: &[String]) -> Option<String> {
    let tables = lines
        .iter()
        .filter(|l| l.contains("service table: "))
        .count();
    (tables > TABLE_LINES_WARN).then(|| {
        format!(
            "warning: the run printed {tables} lines of service table, more than {TABLE_LINES_WARN}: the console volume may slow the services"
        )
    })
}

/// The first line of a run in which the console's driver says a record of the kernel log came with
/// no notification (`uart: log wake missed N records`, services/uart), as the message that fails
/// the run. The word is taken as far as `log wake mis`, since another line may cut the text.
pub(crate) fn missed_log_wake(lines: &[String]) -> Option<String> {
    lines
        .iter()
        .find(|l| l.contains("log wake mis"))
        .map(|line| {
            format!("the kernel did not wake the console's driver for a record of its log: {line}")
        })
}

/// The first line of a run in which a program says its budget was refused (`<program>: the budget
/// of <name> is refused: ...`, `rt::budget::bind`), as a message that names the program and the
/// budget. The text may be cut by another program's line at the console, so the word `refused`
/// is taken as far as `ref`.
fn refused_budget(lines: &[String]) -> Option<String> {
    lines.iter().find_map(|line| {
        let (head, rest) = line.split_once(": the budget of ")?;
        let (name, _) = rest.split_once(" is ref")?;
        let program = head.rsplit(' ').next().unwrap_or(head);
        Some(format!(
            "the budget `{name}` of the program `{program}` was refused by the kernel, and the program serves with none: {line}"
        ))
    })
}

/// Runs `cmd` with /dev/null on its stdin (Input::Null), echoing and
/// collecting its lines, until a line contains `stop_marker`, where the
/// lines end, until the child exits, or until `timeout` passes (Run).
pub fn run_until(
    cmd: Command,
    timeout: Duration,
    stop_marker: Option<&str>,
) -> Result<Outcome, String> {
    run_until_staged(cmd, timeout, stop_marker, None)
}

/// Whether `marker` is init's line for the end of a program, `init: <program> ended` and what
/// follows: init writes it straight to the console, and the last line of a probe that prints
/// through the terminal service comes in no fixed order with it, either side of it (the race
/// stafeto#538 settled for five probes).
pub fn is_init_end_marker(marker: &str) -> bool {
    marker.starts_with("init: ") && marker.contains(" ended")
}

/// `run_until` for a probe with two lines that end it in no fixed order, init's end line
/// (`init: <program> ended: ...`) and the probe's own last line, which goes through the terminal
/// service: stops once every one of `markers` has come, and keeps the lines up to the last of
/// them. The first of `markers` is init's end line: what the services print in measures
/// (`service step:` and the like) after it is left out, as it is when a run stops on it: init is
/// stopping them then, and a step of the shutdown is no measure of the probe.
pub fn run_until_all(cmd: Command, timeout: Duration, markers: &[&str]) -> Result<Outcome, String> {
    let mut run = Run::start(cmd, Input::Null)?;
    let deadline = Instant::now() + guard(timeout);
    let mut seen: Vec<Option<usize>> = vec![None; markers.len()];
    let mut checked = 0;
    loop {
        for (i, line) in run.lines.iter().enumerate().skip(checked) {
            for (k, marker) in markers.iter().enumerate() {
                if seen[k].is_none() && line.contains(marker) {
                    seen[k] = Some(i);
                }
            }
        }
        checked = run.lines.len();
        if seen.iter().all(Option::is_some) {
            // The first marker is init's end line, which main's runs stopped on.
            let first = seen[0].unwrap_or(0);
            let last = seen.iter().flatten().max().copied().unwrap_or(0);
            let mut outcome = run.end(End::Marker(last));
            drop_measures_after(&mut outcome.lines, first);
            return Ok(outcome);
        }
        match run.wait(deadline) {
            Wait::Came => {}
            Wait::Deadline => return Ok(run.end(End::TimedOut)),
            Wait::Ended if run.line_start < run.transcript.bytes.len() => run.end_line(),
            Wait::Ended => break,
        }
    }
    loop {
        if let Some(status) = run.child.try_wait().map_err(|e| e.to_string())? {
            return Ok(run.end(End::Exited(status)));
        }
        if Instant::now() >= deadline {
            return Ok(run.end(End::TimedOut));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// `run_until` that also stops at the first line `found` accepts: for a break whose proof is one
/// line, with nothing the rest of the run could take back.
pub fn run_until_found(
    cmd: Command,
    timeout: Duration,
    stop_marker: &str,
    found: fn(&str) -> bool,
) -> Result<Outcome, String> {
    let mut run = Run::start(cmd, Input::Null)?;
    let deadline = Instant::now() + guard(timeout);
    let mut checked = 0;
    loop {
        if let Some(at) = run.lines[checked..]
            .iter()
            .position(|l| l.contains(stop_marker) || found(l))
        {
            return Ok(run.end(End::Marker(checked + at)));
        }
        checked = run.lines.len();
        match run.wait(deadline) {
            Wait::Came => {}
            Wait::Deadline => return Ok(run.end(End::TimedOut)),
            Wait::Ended if run.line_start < run.transcript.bytes.len() => run.end_line(),
            Wait::Ended => break,
        }
    }
    loop {
        if let Some(status) = run.child.try_wait().map_err(|e| e.to_string())? {
            return Ok(run.end(End::Exited(status)));
        }
        if Instant::now() >= deadline {
            return Ok(run.end(End::TimedOut));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Leaves out of `lines` the lines the services print for their measures (`service step:`,
/// `service table:`, `service wait:`, `service gap:`, `service preempt:`, `service heartbeat:`)
/// that stand after place `first`, the place of init's end line.
fn drop_measures_after(lines: &mut Vec<String>, first: usize) {
    let mut at = 0;
    lines.retain(|l| {
        at += 1;
        at - 1 <= first || !l.starts_with("service ")
    });
}

/// The factor of the waits that only guard a run against a hang (`guard`). The pool of a full run
/// sets it above 1 for its own phase: six guests and the host stream share the machine, and a
/// boot that takes 8 s alone takes 30 s there. The quiet lanes and the runs of one probe keep 1.
static WAIT_SCALE: AtomicU32 = AtomicU32::new(1);

thread_local! {
    /// Set inside `exact`: the waits of this thread keep their length.
    static EXACT_WAITS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Sets the factor of the hang guards (1 restores the lengths as written).
pub fn set_wait_scale(factor: u32) {
    WAIT_SCALE.store(factor.max(1), Ordering::Relaxed);
}

/// The factor now in force.
pub fn wait_scale() -> u32 {
    WAIT_SCALE.load(Ordering::Relaxed)
}

/// `timeout` as a hang guard: multiplied by the factor in force. The waits of `expect`,
/// `expect_line`, `expect_seen`, `expect_times`, `expect_bytes`, `exit_within`, and the overall
/// timeout of `run_until`, `run_until_all` and `run_until_staged` go through it. A stage limit
/// (`Stage::within`), a wait that is a measure and a wait whose length is the verdict (a break
/// the probe must see hang) do not: the last run in `exact`.
fn guard(timeout: Duration) -> Duration {
    scaled(
        timeout,
        wait_scale(),
        EXACT_WAITS.with(std::cell::Cell::get),
    )
}

fn scaled(timeout: Duration, factor: u32, exact: bool) -> Duration {
    if exact {
        timeout
    } else {
        timeout * factor.max(1)
    }
}

/// Runs `f` with the waits of this thread at the length written: for a probe that takes the end of
/// a run by its timeout as the verdict (a break that hangs).
pub fn exact<T>(f: impl FnOnce() -> T) -> T {
    let before = EXACT_WAITS.with(|c| c.replace(true));
    let out = f();
    EXACT_WAITS.with(|c| c.set(before));
    out
}

/// A limit on one stage of a run: once a line contains `after`, a line that
/// contains `until` must come within `within` of the clock of the host, or
/// the run is cut as timed out. The probes that a broken service leaves
/// waiting (a starved guest cannot say so itself) fail in `within` and not
/// at the end of the whole run.
#[derive(Clone, Copy)]
pub struct Stage<'a> {
    pub after: &'a str,
    pub until: &'a str,
    pub within: Duration,
}

/// `run_until` with an optional stage limit.
pub fn run_until_staged(
    cmd: Command,
    timeout: Duration,
    stop_marker: Option<&str>,
    stage: Option<Stage<'_>>,
) -> Result<Outcome, String> {
    let mut run = Run::start(cmd, Input::Null)?;
    let deadline = Instant::now() + guard(timeout);
    let mut stage_deadline: Option<Instant> = None;
    let mut checked = 0;
    loop {
        if let Some(marker) = stop_marker
            && let Some(at) = run.lines[checked..].iter().position(|l| l.contains(marker))
        {
            return Ok(run.end(End::Marker(checked + at)));
        }
        if let Some(stage) = stage {
            for line in &run.lines[checked..] {
                if line.contains(stage.until) {
                    stage_deadline = None;
                } else if line.contains(stage.after) {
                    stage_deadline = Some(Instant::now() + stage.within);
                }
            }
        }
        checked = run.lines.len();
        let limit = stage_deadline.map_or(deadline, |at| at.min(deadline));
        match run.wait(limit) {
            Wait::Came => {}
            Wait::Deadline => return Ok(run.end(End::TimedOut)),
            Wait::Ended if run.line_start < run.transcript.bytes.len() => run.end_line(),
            Wait::Ended => break,
        }
    }
    // The output ended, but the child may still run: its exit is polled
    // so that the deadline still holds.
    loop {
        if let Some(status) = run.child.try_wait().map_err(|e| e.to_string())? {
            return Ok(run.end(End::Exited(status)));
        }
        if Instant::now() >= deadline {
            return Ok(run.end(End::TimedOut));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The line that ended a run, for a failure message: the last line of init
/// that says a program ended (`init: <program> ended: exit code 20`), or
/// else the last line.
fn end_line(lines: &[String]) -> &str {
    lines
        .iter()
        .rev()
        .find(|l| is_init_end_marker(l))
        .or(lines.last())
        .map_or("(no line)", String::as_str)
}

fn tail(lines: &[String]) -> &[String] {
    &lines[lines.len().saturating_sub(10)..]
}

/// A run xtask stopped on its last line, which is `line` whole
/// (run_until): the machine still ran, so the run has no exit status. No
/// line has KERNEL PANIC.
pub fn expect_stopped_on(o: &Outcome, line: &str) -> Result<(), String> {
    // The line that stopped the run is the last, or, for init's end line
    // (`is_init_end_marker`), one of the last: the probe's own lines may follow it.
    let stopped = o.lines.last().is_some_and(|l| l == line)
        || (is_init_end_marker(line) && o.lines.iter().any(|l| l == line));
    if !o.stopped_on_marker || !stopped {
        return Err(format!(
            "QEMU was not stopped on {line:?}; the end line it got: {:?}; last lines: {:?}",
            end_line(&o.lines),
            tail(&o.lines)
        ));
    }
    match o.lines.iter().find(|l| l.contains("KERNEL PANIC")) {
        Some(panic) => Err(format!("the kernel panicked: {panic}")),
        None => Ok(()),
    }
}

/// Some line must be `line`, whole.
pub fn expect_line(o: &Outcome, line: &str) -> Result<(), String> {
    if o.lines.iter().any(|l| marker_in(l, line)) {
        Ok(())
    } else {
        Err(format!(
            "no line is {line:?}; last lines: {:?}",
            tail(&o.lines)
        ))
    }
}

/// Some line must end with `tail`, which is itself whole: the line of one
/// debug_write call (up to 64 bytes) comes unbroken, but it can follow the
/// head of a longer line that another process is still writing in pieces.
pub fn expect_line_end(o: &Outcome, tail_text: &str) -> Result<(), String> {
    if o.lines.iter().any(|l| l.ends_with(tail_text)) {
        Ok(())
    } else {
        Err(format!(
            "no line ends with {tail_text:?}; last lines: {:?}",
            tail(&o.lines)
        ))
    }
}

/// Some line must contain `marker`.
pub fn expect_marker(o: &Outcome, marker: &str) -> Result<(), String> {
    if o.lines.iter().any(|l| l.contains(marker)) {
        Ok(())
    } else {
        Err(format!(
            "kernel never printed {marker:?}; last lines: {:?}",
            tail(&o.lines)
        ))
    }
}

/// The first number after `prefix` on the first line that contains it,
/// anywhere in the line.
pub fn number_after(lines: &[String], prefix: &str) -> Option<u64> {
    let rest = lines
        .iter()
        .find_map(|l| l.find(prefix).map(|i| &l[i + prefix.len()..]))?;
    let digits: String = rest
        .trim_start()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

/// The hex value starting at `line[at + 2..]` (right after a `0x`).
fn hex_at(line: &str, at: usize) -> Option<u64> {
    let digits: String = line[at + 2..]
        .chars()
        .take_while(char::is_ascii_hexdigit)
        .collect();
    u64::from_str_radix(&digits, 16).ok()
}

/// The address after `ELR=0x` on the kernel's panic line, if any.
fn elr_in_panic(lines: &[String]) -> Option<u64> {
    let line = lines.iter().find(|l| l.contains("ELR=0x"))?;
    hex_at(line, line.find("ELR=0x")? + "ELR=".len())
}

/// Addresses on backtrace frame lines (`kcore::backtrace`'s `  #N  0x...`).
pub fn backtrace_addresses(lines: &[String]) -> Vec<u64> {
    lines
        .iter()
        .filter(|l| l.trim_start().starts_with('#'))
        .filter_map(|l| l.find("0x").and_then(|at| hex_at(l, at)))
        .collect()
}

/// The backtrace must name the interrupted instruction (its `ELR`) and at
/// least one caller above it: proof that exception entry recorded a frame
/// linking the fault into the backtrace, beyond the panic handler's own
/// frames (which a backtrace prints regardless of that record).
pub fn backtrace_names_the_fault(lines: &[String]) -> Result<(), String> {
    let elr = elr_in_panic(lines).ok_or("no panic line with ELR=0x...")?;
    let frames = backtrace_addresses(lines);
    let at = frames
        .iter()
        .position(|&a| a == elr)
        .ok_or_else(|| format!("ELR {elr:#x} is not in the backtrace: {frames:#x?}"))?;
    if at + 1 >= frames.len() {
        return Err(format!("ELR {elr:#x} is the last frame in the backtrace"));
    }
    Ok(())
}

/// The address range of the function `name` in `llvm-nm -C --print-size`
/// output (lines of address, size, type and name).
pub fn symbol_range(nm: &str, name: &str) -> Option<Range<u64>> {
    nm.lines().find_map(|l| {
        let mut f = l.splitn(4, ' ');
        let (addr, size, _kind, sym) = (f.next()?, f.next()?, f.next()?, f.next()?);
        if sym != name {
            return None;
        }
        let addr = u64::from_str_radix(addr, 16).ok()?;
        Some(addr..addr + u64::from_str_radix(size, 16).ok()?)
    })
}

/// Rust module paths that must never reach the shipped image (spec 3.4):
/// the kernel's own tests and the hooks that call them.
const TEST_MODULES: [&str; 2] = ["kernel::ktest", "kernel::testpoint"];

/// The lines of `llvm-nm -C` output that name a symbol in a test module
/// (TEST_MODULES), matched as a substring so a closure or a generic
/// instantiation of a test function is caught too.
pub fn test_symbols(nm: &str) -> Vec<&str> {
    nm.lines()
        .filter(|l| TEST_MODULES.iter().any(|m| l.contains(m)))
        .collect()
}

/// The report of a stack overflow in the recursive function `f`: the
/// panic line's ELR lies in `f`, and the backtrace shows the ELR and, above
/// it, more frames of `f`. Those frames come from the kernel stack, while the
/// report runs on the emergency stack: proof that the walk crossed over.
pub fn overflow_report_names(lines: &[String], f: Range<u64>) -> Result<(), String> {
    let elr = elr_in_panic(lines).ok_or("no panic line with ELR=0x...")?;
    if !f.contains(&elr) {
        return Err(format!("ELR {elr:#x} is outside the recursion {f:#x?}"));
    }
    let frames = backtrace_addresses(lines);
    let at = frames
        .iter()
        .position(|&a| a == elr)
        .ok_or_else(|| format!("ELR {elr:#x} is not in the backtrace: {frames:#x?}"))?;
    if !frames[at + 1..].iter().any(|a| f.contains(a)) {
        return Err(format!(
            "the backtrace has no frames of the recursion above the ELR: {frames:#x?}"
        ));
    }
    Ok(())
}

/// QEMU must have finished before the deadline: the error says it timed
/// out and gives the last lines.
pub fn expect_not_timed_out(o: &Outcome) -> Result<(), String> {
    if o.timed_out {
        Err(format!("QEMU timed out; last lines: {:?}", tail(&o.lines)))
    } else {
        Ok(())
    }
}

/// The machine must power itself off before the deadline, with status 0.
pub fn expect_powered_off(o: &Outcome) -> Result<(), String> {
    expect_not_timed_out(o)?;
    match o.status {
        Some(s) if s.success() => Ok(()),
        other => Err(format!("QEMU exit status {other:?}")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestReport {
    /// The tests that said why they did not run, `TEST <name> skipped: <why>`.
    pub skipped: Vec<(String, String)>,
    pub passed: Vec<String>,
    pub failed: Vec<(String, String)>,
    /// Failures the run counted itself (`failed=<n>`).
    pub done: Option<u32>,
    /// Tests the run says it has (`total=<n>`), when it says so.
    pub total: Option<u32>,
}

/// Reads `TEST <name> ok`, `TEST <name> FAIL <why>`, `TEST <name> skipped: <why>` and
/// `TESTS DONE [total=<n>] failed=<n>` lines.
pub fn parse_report(lines: &[String]) -> TestReport {
    let mut r = TestReport {
        skipped: Vec::new(),
        passed: Vec::new(),
        failed: Vec::new(),
        done: None,
        total: None,
    };
    for line in lines {
        if let Some(rest) = line.strip_prefix("TEST ") {
            let mut parts = rest.splitn(3, ' ');
            let name = parts.next().unwrap_or_default().to_string();
            match parts.next() {
                Some("ok") => r.passed.push(name),
                Some("skipped:") => r
                    .skipped
                    .push((name, parts.next().unwrap_or_default().to_string())),
                Some("FAIL") => r
                    .failed
                    .push((name, parts.next().unwrap_or_default().to_string())),
                _ => {}
            }
        } else if let Some(rest) = line.strip_prefix("TESTS DONE ") {
            for field in rest.split_whitespace() {
                if let Some(n) = field.strip_prefix("total=") {
                    r.total = n.parse().ok();
                } else if let Some(n) = field.strip_prefix("failed=") {
                    r.done = n.parse().ok();
                }
            }
        }
    }
    r
}

/// A run that ends with init's exit with `code` (spec 7.9, 15.2): the
/// output has exactly one line with KERNEL PANIC, the line after it is
/// exactly `init exited with code <code>`, both come after the first line
/// that starts with `after`, and the machine powered itself off in time
/// with status 0.
pub fn expect_init_exit(o: &Outcome, after: &str, code: u64) -> Result<(), String> {
    expect_powered_off(o)?;
    let panics: Vec<usize> = o
        .lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.contains("KERNEL PANIC"))
        .map(|(i, _)| i)
        .collect();
    let &[at] = &panics[..] else {
        return Err(format!(
            "{} lines with KERNEL PANIC, one expected; last lines: {:?}",
            panics.len(),
            tail(&o.lines)
        ));
    };
    let exit = format!("init exited with code {code}");
    match o.lines.get(at + 1) {
        Some(line) if *line == exit => {}
        other => {
            return Err(format!(
                "the kernel panicked with {other:?} after {:?}, {exit:?} expected",
                o.lines[at]
            ));
        }
    }
    match o.lines.iter().position(|l| l.starts_with(after)) {
        Some(start) if start < at => Ok(()),
        Some(_) => Err(format!("the kernel panicked before {after:?}")),
        None => Err(format!(
            "no line starts with {after:?}; last lines: {:?}",
            tail(&o.lines)
        )),
    }
}

/// The line the kernel prints before it powers the machine off at init's
/// exit with abi::INIT_END_OFF (spec 7.9).
pub const SYSTEM_OFF_LINE: &str = "stafeto: system off";
/// In its place from a kernel that resets where another would power off.
pub const OFF_RESETS_LINE: &str = "stafeto: power off asked, this kernel resets the machine";
/// The same before PSCI SYSTEM_RESET, at abi::INIT_END_RESET.
pub const SYSTEM_RESET_LINE: &str = "stafeto: system reset";

/// A run that ends with init's exit with abi::INIT_END_OFF (spec 7.9): the
/// output has the line `stafeto: system off` exactly once, no line with
/// KERNEL PANIC and none of init's exit panic, and the machine powered
/// itself off in time with status 0.
pub fn expect_system_off(o: &Outcome) -> Result<(), String> {
    expect_powered_off(o)?;
    expect_no_panic(&o.lines)?;
    let said = o.lines.iter().filter(|l| *l == SYSTEM_OFF_LINE).count();
    if said != 1 {
        return Err(format!(
            "{said} lines {SYSTEM_OFF_LINE:?}, one expected; last lines: {:?}",
            tail(&o.lines)
        ));
    }
    Ok(())
}

/// A run that ended with init's exit: no line the console driver showed
/// before the line with `from` (init's line of the stop of the console
/// record) comes again between that line and SYSTEM_OFF_LINE. The kernel's end path prints what the driver did not
/// take; a record the driver took (`peek_shared` on another CPU) printed
/// again is the repeat this finds. Empty lines and the kernel's count of
/// lost records are not compared.
pub fn expect_no_replay_at_the_end(lines: &[String], from: &str) -> Result<(), String> {
    let Some(at) = lines.iter().position(|l| l.contains(from)) else {
        return Err(format!(
            "no line with {from:?}; last lines: {:?}",
            tail(lines)
        ));
    };
    let Some(off) = lines[at..].iter().position(|l| l == SYSTEM_OFF_LINE) else {
        return Err(format!("no line {SYSTEM_OFF_LINE:?} after {from:?}"));
    };
    for line in &lines[at + 1..at + off] {
        if line.trim().is_empty() || line.starts_with("[kernel log:") {
            continue;
        }
        if lines[..=at].iter().any(|l| l == line) {
            return Err(format!(
                "the line {line:?} shown before {from:?} comes again before {SYSTEM_OFF_LINE:?}"
            ));
        }
    }
    Ok(())
}

/// The lines of `marks` come in that order: each mark is found in a line after
/// the line of the mark before it (a line holds the text of its mark).
pub fn expect_in_order(lines: &[String], marks: &[&str]) -> Result<(), String> {
    let mut from = 0;
    for mark in marks {
        match lines[from..].iter().position(|l| l.contains(mark)) {
            Some(at) => from += at + 1,
            None => {
                return Err(format!(
                    "no line with {mark:?} after line {from}; the order wanted: {marks:?}; last lines: {:?}",
                    tail(lines)
                ));
            }
        }
    }
    Ok(())
}

/// The kernel's first line of a boot.
pub fn is_banner(line: &str) -> bool {
    line.starts_with("stafeto ") && line.ends_with(" booting")
}

/// A run that ends with init's exit with abi::INIT_END_RESET (spec 7.9),
/// which xtask ended through the monitor after the machine booted again:
/// a banner, then the line `stafeto: system reset`, then another banner,
/// and no panic anywhere. The exit status is left to the caller: it is
/// that of a QEMU xtask told to quit.
pub fn expect_system_reset(lines: &[String]) -> Result<(), String> {
    expect_no_panic(lines)?;
    let Some(reset) = lines.iter().position(|l| l == SYSTEM_RESET_LINE) else {
        return Err(format!(
            "no line {SYSTEM_RESET_LINE:?}; last lines: {:?}",
            tail(lines)
        ));
    };
    if !lines[..reset].iter().any(|l| is_banner(l)) {
        return Err(format!("no boot banner before {SYSTEM_RESET_LINE:?}"));
    }
    if !lines[reset + 1..].iter().any(|l| is_banner(l)) {
        return Err(format!(
            "no second boot banner after {SYSTEM_RESET_LINE:?}; last lines: {:?}",
            tail(lines)
        ));
    }
    Ok(())
}

/// No line of the run has KERNEL PANIC or init's exit message.
fn expect_no_panic(lines: &[String]) -> Result<(), String> {
    match lines
        .iter()
        .find(|l| l.contains("KERNEL PANIC") || l.contains("init exited"))
    {
        Some(l) => Err(format!("the kernel panicked: {l:?}")),
        None => Ok(()),
    }
}

/// A run of tests in QEMU finished in time with status 0, or xtask
/// stopped it on a line (run_until), some tests passed, none failed, and
/// the run said so in its `TESTS DONE` line. A panic powers the machine
/// off with status 0 as well (spec 14), so with no `exit` any line with
/// KERNEL PANIC fails the run; a run of the test init ends with the panic
/// of init's exit, and `exit` is its expected code (expect_init_exit after
/// `TESTS DONE`). Failed tests are named first: the test init exits with
/// their count.
pub fn verdict(o: &Outcome, r: &TestReport, exit: Option<u64>) -> Result<(), String> {
    expect_not_timed_out(o)?;
    if !r.failed.is_empty() {
        return Err(format!("{} test(s) failed: {:?}", r.failed.len(), r.failed));
    }
    match exit {
        Some(code) => expect_init_exit(o, "TESTS DONE ", code)?,
        None => {
            // The line after the first says what the panic is.
            if let Some(at) = o.lines.iter().position(|l| l.contains("KERNEL PANIC")) {
                let next = o.lines[at + 1..].iter().find(|l| !l.trim().is_empty());
                let next = next.map_or("", String::as_str);
                return Err(format!("the kernel panicked: {} {next}", o.lines[at]));
            }
        }
    }
    match r.done {
        Some(0) => {}
        Some(n) => return Err(format!("the run reported {n} failed test(s)")),
        None => {
            return Err(format!(
                "no TESTS DONE line; last lines: {:?}",
                tail(&o.lines)
            ));
        }
    }
    if r.passed.is_empty() {
        return Err("no tests ran".into());
    }
    match o.status {
        Some(s) if s.success() => Ok(()),
        None if o.stopped_on_marker => Ok(()),
        other => Err(format!("QEMU exit status {other:?}")),
    }
}

/// The tests of the report that did not run for the lack of CPUs.
pub fn skipped_for_cpus(lines: &[String]) -> Vec<String> {
    parse_report(lines)
        .skipped
        .into_iter()
        .filter(|(_, why)| {
            why.strip_prefix("needs ")
                .and_then(|w| w.strip_suffix(" CPUs"))
                .is_some_and(|n| n.parse::<u32>().is_ok())
        })
        .map(|(name, why)| format!("{name} ({why})"))
        .collect()
}

/// As `verdict`, for a run that counts its tests: it prints
/// `TESTS DONE total=<n> ...`, and each of the n passed or said why it was skipped, once. A test line
/// that went missing in the output fails the run.
pub fn counted_verdict(o: &Outcome, r: &TestReport, exit: Option<u64>) -> Result<(), String> {
    verdict(o, r, exit)?;
    let total = r.total.ok_or("the run never said how many tests it has")?;
    let mut names = r.passed.clone();
    names.extend(r.skipped.iter().map(|(name, _)| name.clone()));
    let reported = names.len();
    names.sort();
    names.dedup();
    if names.len() != reported {
        return Err(format!("a test reported twice: {:?}", r.passed));
    }
    if reported != total as usize {
        return Err(format!(
            "{reported} of {total} tests reported: {:?}",
            r.passed
        ));
    }
    Ok(())
}

/// The test of the test init that fails under HVF, and its reason: QEMU
/// under HVF reads an address with no device as 0 and injects no
/// external abort (spec 7.9), so the child reading a window on a hole does
/// not fault.
pub const HOLE_TEST: &str = "window_over_a_hole_faults_only_its_process";
pub const HOLE_READS_ZERO: &str = "the child read the hole and did not fault";

/// As `counted_verdict`, for a run of the test init under HVF (spec
/// 15.2): HOLE_TEST fails with HOLE_READS_ZERO, the run counts that one
/// failure, every other test passes once, and init exits with 1, its
/// count of failures. Any other failure, another reason, or HOLE_TEST
/// passing fails the run: a QEMU that starts to inject the abort shows up
/// here.
pub fn hvf_verdict(o: &Outcome, r: &TestReport) -> Result<(), String> {
    let hole = (HOLE_TEST.to_string(), HOLE_READS_ZERO.to_string());
    if r.failed != [hole] || r.done != Some(1) {
        return Err(format!(
            "under HVF only {HOLE_TEST} fails, with {HOLE_READS_ZERO:?}; this run failed {:?}, counting {:?}",
            r.failed, r.done
        ));
    }
    let mut all = r.clone();
    all.passed.push(HOLE_TEST.to_string());
    all.failed.clear();
    all.done = Some(0);
    counted_verdict(o, &all, Some(1))
}

/// Why `cargo xtask hvf` cannot run here, if it cannot (spec 14): the host
/// must be macOS on Apple silicon (`os`, `arch` as std::env::consts gives
/// them), `sysctl -n kern.hv_support` must print 1, which a Mac in a
/// virtual machine without nested virtualization does not, and
/// `qemu-system-aarch64 -accel help` must run and list hvf.
pub fn hvf_host(os: &str, arch: &str, hv_support: &str, accels: &str) -> Result<(), String> {
    if (os, arch) != ("macos", "aarch64") {
        return Err(format!("this is {os} on {arch}"));
    }
    if hv_support.trim() != "1" {
        return Err("kern.hv_support is not 1".into());
    }
    if accels.trim().is_empty() {
        return Err("qemu-system-aarch64 did not run".into());
    }
    if !accels.lines().any(|l| l.trim() == "hvf") {
        return Err("qemu-system-aarch64 -accel help lists no hvf".into());
    }
    Ok(())
}

/// `lines` with each occurrence of the whole line `marker` that another program's line took in
/// (two writers on one console: `text isgpu: screen released` and ` kept` on the next line)
/// taken out of it, the line it interrupted joined again, and a line of `marker` of its own put
/// at the end for it. A `marker` that stands at the start of a line is left where it is. Only
/// for a marker that no text of any program holds as a part.
pub fn unglued(lines: &[String], marker: &str) -> Vec<String> {
    if marker.is_empty() {
        return lines.to_vec();
    }
    let mut text = lines.join("\n");
    let (mut from, mut extra) = (0, 0);
    while let Some(at) = text[from..].find(marker).map(|i| i + from) {
        let end = at + marker.len();
        if at > 0 && !text[..at].ends_with('\n') {
            let end = if text[end..].starts_with('\n') {
                end + 1
            } else {
                end
            };
            text.replace_range(at..end, "");
            extra += 1;
            from = at;
        } else {
            from = end;
        }
    }
    let mut out: Vec<String> = text.split('\n').map(str::to_owned).collect();
    out.extend(std::iter::repeat_n(marker.to_owned(), extra));
    out
}

/// The starts of the lines that a service or init prints on its own while another program's
/// long line goes out in several writes from another CPU: the timing lines of lib/rt
/// (`service step:`, `service table:`, `service heartbeat:`, `service wait:`, `service wait cut:`,
/// `service step cpu lost:`, `service gap:`, `service gap spent:`, `service preempt:`, `service beats:`), the lines of the compositor's bands
/// (`service band`), the audit and profile lines of ramfs, and the lines of init.
const INTRUDERS: [&str; 14] = [
    "service step: ",
    "service step cpu lost: ",
    "service table: ",
    "service heartbeat: ",
    "service wait: ",
    "service wait cut: ",
    "service gap: ",
    "service gap spent: ",
    "service preempt: ",
    "service beats: ",
    "service band",
    "ramfs: audit round ",
    "ramfs: prof ",
    "init: ",
];

/// Where the first intruder starts inside `line` (after at least one byte of another text), if
/// a line of a service or init has cut into it. The rule: an `INTRUDERS` start that is not at
/// the start of the line and does not follow one of ``-"'`(<:/`` (a name such as `posix-init: `,
/// a quotation); `init: ` after a space too (`uart init: ` is a text of a program). A text that
/// holds such a start in the middle and no other writer cut into it cannot be told from a cut
/// line, so no program prints one.
fn intruder_at(line: &str) -> Option<usize> {
    // Direct debug_write strips the tags of a long line. At a piece
    // boundary another writer can acquire the port before the next call.
    for at in (console_line::PAYLOAD..line.len()).step_by(console_line::PAYLOAD) {
        if let Some(rest) = line.get(at..)
            && [
                "datafs: serve ran ",
                "layerd: serve ran ",
                "net: frames ",
                "net-probe: ",
                "virtio-net: ",
            ]
            .iter()
            .any(|tag| rest.starts_with(tag))
        {
            return Some(at);
        }
    }
    INTRUDERS
        .iter()
        .flat_map(|tag| {
            line.match_indices(tag).filter_map(move |(at, _)| {
                let before = line[..at].chars().next_back()?;
                let quoted = "-\"'`(<:/".contains(before) || (*tag == "init: " && before == ' ');
                (!quoted).then_some(at)
            })
        })
        .min()
}

/// The wait of `expect_seen`: the marker is the line or its end. What stands before it can be the
/// echo of a command that the shell was still printing, which no list of tags can name.
fn ends_in(line: &str, marker: &str) -> bool {
    line.ends_with(marker)
}

/// Match the entire marker. A recognisable unfinished record can precede
/// it on the same physical line. A quotation or an arbitrary suffix cannot.
pub(crate) fn marker_in(line: &str, marker: &str) -> bool {
    line == marker
        || (!marker.is_empty()
            && line.strip_suffix(marker).is_some_and(|head| {
                [
                    "net: frames ",
                    "service step: ",
                    "ramfs: prof ",
                    "datafs: serve ran ",
                    "layerd: serve ran ",
                ]
                .iter()
                .any(|tag| head.starts_with(tag))
                    && marker.contains(": ")
                    && !head.contains(['"', '\'', '`'])
            }))
}

/// Puts back the lines that another writer cut into, as the lines of a run come in one by one:
/// a line that holds an intruder (`intruder_at`) gives the intruder out whole at once, and the
/// start of the line waits for the next line, which holds the rest of it; the two join, and the
/// result is looked at again, for a second intruder. At the end of the run (`finish`) a start
/// that no rest came to goes out as it is, after its intruder.
#[derive(Default)]
struct Rejoin {
    head: Option<String>,
}

impl Rejoin {
    fn push(&mut self, line: String, out: &mut Vec<String>) {
        let mut line = match self.head.take() {
            Some(head) => head + &line,
            None => line,
        };
        if let Some(at) = intruder_at(&line) {
            out.push(line[at..].to_owned());
            line.truncate(at);
            self.head = Some(line);
        } else {
            out.push(line);
        }
    }

    fn finish(&mut self, out: &mut Vec<String>) {
        out.extend(self.head.take());
    }
}

/// `lines` with the lines of services and init that cut into another line taken out and the
/// cut line whole (`Rejoin`): what every run's output goes through.
#[cfg(test)]
pub fn rejoin_lines(lines: &[String]) -> Vec<String> {
    let (mut rejoin, mut out) = (Rejoin::default(), Vec::with_capacity(lines.len()));
    for line in lines {
        rejoin.push(line.clone(), &mut out);
    }
    rejoin.finish(&mut out);
    out
}

#[cfg(test)]
mod tests {
    /// The general disk keeps the host's flush; the frame image's temporary disk drops it.
    #[test]
    fn the_times_of_a_run_of_qemu_are_one_line() {
        let stat = "17 (qemu (tcg) x) S 1 17 17 0 -1 0 1 0 0 0 250 63 0 0 20 0 3 0 9 0 0";
        assert_eq!(cpu_ticks(stat), Some(313));
        assert_eq!(times_line(12.34, 313), "== qemu: wall 12.3 s cpu 3.1 s");
        assert_eq!(times_line(0.5, 0), "== qemu: wall 0.5 s cpu - s");
    }

    #[test]
    fn only_the_frame_disk_swallows_the_flush() {
        let path = std::path::Path::new("/tmp/d.img");
        let general = super::store(path, None).join(" ");
        assert!(general.contains("cache=writeback") && !general.contains("cache=unsafe"));
        let frame = super::store_unsafe(path).join(" ");
        assert!(frame.contains("cache=unsafe") && !frame.contains("cache=writeback"));
        assert!(frame.contains("virtio-blk-pci,drive=store"));
    }

    fn owned(v: &[&str]) -> Vec<String> {
        v.iter().map(|l| (*l).to_owned()).collect()
    }

    #[test]
    fn live_wait_and_final_output_recover_a_cut_service_line() {
        // batch-19-fix-guests-2.log, two CPUs sharing the debug port.
        let first = "layer-names: links with long names made and removed make thdatafs: serve ran 1246 us in 249 ms, 4279 overruns, 13 in this span";
        let rest = "e arena compact ok";
        let wanted =
            "layer-names: links with long names made and removed make the arena compact ok";
        let mut t = Transcript::new(format!("{first}\r\n").as_bytes());
        let mut seen = 0;
        let mut join = Rejoin::default();
        let matches = |l: &str| marker_in(l, wanted);
        assert!(
            t.find_line_resuming(matches, &mut seen, &mut join)
                .is_none()
        );
        t.extend(format!("{rest}\r\n").as_bytes());
        assert_eq!(
            t.find_line_resuming(matches, &mut seen, &mut join)
                .as_deref(),
            Some(wanted)
        );
        let lines = rejoin_lines(&owned(&[first, rest]));
        assert_eq!(lines, [&first[console_line::PAYLOAD..], wanted]);
        let bad = rejoin_lines(&owned(&[first, "e arena compact FAILED"]));
        assert!(!bad.iter().any(|l| matches(l)));
        assert!(bad[1].ends_with("FAILED"));
        assert!(!matches(&format!("wrong: {wanted}")));
    }

    /// The echo of a command of `users` was cut by the line of another program, which came whole.
    #[test]
    fn a_wait_sees_a_marker_behind_a_cut_echo() {
        let wanted = "ec2-key: the key of the probe is placed";
        assert!(ends_in(&format!("/ # echo begin-$S{wanted}"), wanted));
        assert!(ends_in(wanted, wanted));
        assert!(!ends_in(&format!("echo '{wanted}'"), wanted));
        assert!(!ends_in("ec2-key: the key of the probe is", wanted));
    }

    /// A client line cut by each kind of intruder is whole again, the intruder out of it.
    #[test]
    fn a_line_cut_by_each_kind_of_intruder_is_rejoined() {
        for intruder in [
            "service step: 5 kind 64 100 ticks detail 0",
            "service table: 1 kind 28 9834 ticks detail 0 preempts 0",
            "service heartbeat: send failed with Busy (period 250000000 ns, priority 50)",
            "service wait: 10 kind 64 29846 ticks of 31452",
            "service wait cut: 10 kind 64 2 ticks of 31452",
            "service step cpu lost: 10 kind 64",
            "service gap: 10 kind 64 3 ticks of 31452",
            "service preempt: 10 kind 64 4 ticks of 31452",
            "service beats: 10 12",
            "service band floor: 17 layers 2 n 3",
            "ramfs: audit round 67",
            "ramfs: prof 3 calls 9 reads 1 snaps 2 budget_ran_us 5 budget_overruns 0",
            "init: uart budget serve: at least 3 overruns, at least 9 in all",
        ] {
            let got = rejoin_lines(&owned(&[
                &format!("probe: a long line that goes out in pieces, bro{intruder}"),
                "ken in the middle, ok",
                "probe: next",
            ]));
            assert_eq!(
                got,
                [
                    intruder,
                    "probe: a long line that goes out in pieces, broken in the middle, ok",
                    "probe: next"
                ],
                "{intruder}"
            );
        }
    }

    /// Two intruders in one client line, and an intruder with another inside it.
    #[test]
    fn two_intruders_in_one_line_are_both_taken_out() {
        let got = rejoin_lines(&owned(&[
            "probe: one long line bservice step: 1 kind 2 3 ticks detail 0",
            "roken twice, hinit: uart ended",
            "ere",
        ]));
        assert_eq!(
            got,
            [
                "service step: 1 kind 2 3 ticks detail 0",
                "init: uart ended",
                "probe: one long line broken twice, here"
            ]
        );
        let got = rejoin_lines(&owned(&[
            "probe: head service wait: 1 kind 2 3 ticks of 4 init: x ended",
            "tail",
        ]));
        assert_eq!(
            got,
            [
                "service wait: 1 kind 2 3 ticks of 4 init: x ended",
                "probe: head tail"
            ]
        );
    }

    /// An intruder in the last line of a run: its rest never came, the intruder goes out
    /// whole and the start stays as it is.
    #[test]
    fn an_intruder_at_the_very_end_of_a_run_is_taken_out() {
        let got = rejoin_lines(&owned(&[
            "probe: a lineservice step: 1 kind 2 3 ticks detail 0",
        ]));
        assert_eq!(
            got,
            ["service step: 1 kind 2 3 ticks detail 0", "probe: a line"]
        );
    }

    /// A real line is never mangled: an intruder start at the start of a line, in a name, in
    /// a quotation, or after a space for `init: `, and a plain log, stay as they are.
    #[test]
    fn a_real_line_with_an_intruder_start_is_left_alone() {
        let real = owned(&[
            "service table: 1 kind 28 9834 ticks detail 0 preempts 0",
            "init: tty ended: exit code 0",
            "posix-init: ok",
            "the line `service step: 5 kind 1 2 ticks detail 0` is quoted",
            "uart init: fine",
            "says \"init: x\" and (service wait: y) and a/ramfs: audit round z",
            "no intruder here",
        ]);
        assert_eq!(rejoin_lines(&real), real);
    }

    use super::*;
    use std::os::unix::process::ExitStatusExt;

    fn sh(script: &str) -> Command {
        let mut c = Command::new("sh");
        c.args(["-c", script]);
        c
    }

    /// A machine whose loader failed ends a wait for a line of the kernel at once.
    #[test]
    fn a_failed_loader_ends_the_wait_at_once() {
        let script = "echo 'efi-loader: refused: not an arm64 Image'; echo STAFETO-EFI-LOADER-FAILED; exec sleep 60";
        let mut run = Run::start(sh(script), Input::Null).unwrap();
        let began = Instant::now();
        let e = run
            .expect_seen(" booting", Duration::from_secs(60))
            .unwrap_err();
        assert!(e.contains("the EFI loader failed"), "{e}");
        assert!(began.elapsed() < Duration::from_secs(30));
        // The marker itself and what came before it are still found.
        run.expect_seen("STAFETO-EFI-LOADER-FAILED", Duration::from_secs(1))
            .unwrap();
        run.stop();
    }

    /// A time-out of the firmware boots the machine once more, with a transcript of the new boot
    /// alone; a second row with a time-out fails.
    #[test]
    fn a_time_out_of_the_firmware_boots_the_machine_once_more() {
        let dir = std::env::temp_dir().join(format!("stafeto-new-boot-{}", crate::unique_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let timed_out = "echo 'NvmExpressPassThru: Timeout occurs for an NVMe command.'; \
             echo 'efi-loader: refused: cannot read stafeto: UEFI Error TIMEOUT: ()'; \
             echo STAFETO-EFI-LOADER-FAILED";
        let given: &'static std::sync::OnceLock<String> = Box::leak(Box::default());
        for first in [true, false] {
            let mark = dir.join(if first { "first" } else { "second" });
            let script = format!(
                "if [ -e '{0}' ]; then echo 'stafeto booting'; else : > '{0}'; {timed_out}; fi; exec sleep 60",
                mark.display()
            );
            let mut run = Run::start(sh(&script), Input::Null).unwrap();
            run.new_boot = given;
            // The wait is under way when the machine boots again: its place in the longer
            // transcript of the failed boot starts over.
            let waited = run.expect_line(
                "a line of the kernel",
                |l| l.starts_with("stafeto "),
                Duration::from_secs(60),
            );
            if first {
                assert_eq!(waited.unwrap(), "stafeto booting");
                assert!(!run.transcript.seen(b"refused"));
                let lines = run.stop().lines;
                assert!(!lines.iter().any(|l| l.contains("refused")), "{lines:?}");
            } else {
                let e = waited.unwrap_err();
                assert!(e.contains("the EFI loader failed"), "{e}");
                run.stop();
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn every_machine_puts_ecam_below_4_gib() {
        for m in MACHINES {
            assert!(m.machine.contains("highmem-ecam=off"), "{}", m.name);
        }
    }

    #[test]
    fn the_its_machine_has_a_network_function_with_msix() {
        assert!(VIRT_ITS.msi() && !VIRT_V3.msi() && !VIRT.msi());
        assert_eq!(
            machine(Some(&"ITS".to_owned())).map(|m| m.machine),
            Ok(VIRT_ITS.machine)
        );
        let on = net_on(&VIRT_ITS, &[]).join(" ");
        assert!(on.contains("-device virtio-net-pci,netdev=n0,bus=pcie.0,addr=0x2,disable-legacy=on,disable-modern=off,vectors=3,mac=52:54:00:12:34:56"));
        assert_eq!(net_on(&VIRT, &[]), net(&[]));
    }

    #[test]
    fn the_store_is_a_modern_blk_at_device_1_with_a_write_cache() {
        let joined = store(Path::new("s.img"), None).join(" ");
        assert!(joined.contains("-drive if=none,id=store,format=raw,file=s.img,cache=writeback,werror=report,rerror=report"));
        assert!(joined.contains(
            "-device virtio-blk-pci,drive=store,bus=pcie.0,addr=0x1,disable-legacy=on,disable-modern=off,vectors=0,num-queues=1,serial=stafeto-store"
        ));
        assert!(!joined.contains("unsafe"));
        let faulty = store(Path::new("s.img"), Some(Path::new("r.cfg"))).join(" ");
        assert!(faulty.contains("driver=throttle,throttle-group=slow,file.driver=raw,file.file.driver=blkdebug,file.file.config=r.cfg,file.file.image.filename=s.img,cache=writeback"));
        assert!(
            faulty.contains("-object throttle-group,id=slow,x-iops-write=1,x-iops-write-max=1")
        );
        assert!(!joined.contains("throttling"));
    }

    #[test]
    fn a_comma_in_a_path_is_doubled_for_the_parser_of_qemu() {
        let plain = store(Path::new("a,b.img"), None).join(" ");
        assert!(plain.contains("file=a,,b.img,cache=writeback"));
        let faulty = store(Path::new("a,b.img"), Some(Path::new("c,d.cfg"))).join(" ");
        assert!(
            faulty.contains("file.file.config=c,,d.cfg,file.file.image.filename=a,,b.img,cache=")
        );
    }

    #[test]
    fn the_store_file_is_made_once_and_kept_at_its_length() {
        let dir = std::env::temp_dir().join(format!("stafeto-store-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s.img");
        store_file(&path, 8192, false).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 8192);
        std::fs::write(&path, [7u8; 8192]).unwrap();
        store_file(&path, 8192, false).unwrap();
        assert_eq!(std::fs::read(&path).unwrap()[0], 7);
        assert!(
            store_file(&path, 4096, false)
                .unwrap_err()
                .contains("--fresh-store")
        );
        store_file(&path, 4096, true).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), vec![0u8; 4096]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn args_select_the_spec_machine_and_boot_image() {
        let a = args(&VIRT, Path::new("k.img"), Some(Path::new("b.img")));
        let joined = a.join(" ");
        assert!(joined.contains("-machine virt,gic-version=2,highmem-ecam=off"));
        assert!(!joined.contains("virtualization"));
        assert!(joined.contains("-cpu cortex-a72"));
        assert!(joined.contains("-m 512M"));
        assert!(joined.contains("-kernel k.img"));
        assert!(joined.contains("-initrd b.img"));
        assert!(
            joined.contains("-global virtio-mmio.force-legacy=false -device virtio-rng-device,bus=virtio-mmio-bus.31")
        );
        assert!(joined.contains("-nic none"), "no default network card");
        assert!(
            !args(&VIRT, Path::new("k.elf"), None)
                .join(" ")
                .contains("-initrd")
        );
    }

    #[test]
    fn the_network_device_sits_on_transport_7_with_the_forwards() {
        let none = net(&[]).join(" ");
        assert!(none.contains("-netdev user,id=n0 "), "{none}");
        assert!(none.contains(
            "-device virtio-net-device,netdev=n0,bus=virtio-mmio-bus.7,mac=52:54:00:12:34:56"
        ));
        let two = net(&[
            Forward {
                proto: Proto::Tcp,
                host: 8080,
                guest: 80,
            },
            Forward {
                proto: Proto::Udp,
                host: 2222,
                guest: 22,
            },
        ])
        .join(" ");
        assert!(
            two.contains(
                "user,id=n0,hostfwd=tcp:127.0.0.1:8080-:80,hostfwd=udp:127.0.0.1:2222-:22"
            )
        );
    }

    #[test]
    fn commands_find_machines_by_name() {
        assert_eq!(machine(None).map(|m| m.name), Ok(VIRT.name));
        let el2 = String::from("EL2");
        assert_eq!(machine(Some(&el2)).map(|m| m.machine), Ok(VIRT_EL2.machine));
        assert!(machine(Some(&String::from("el2"))).is_err());
        let mut names: Vec<_> = MACHINES.iter().map(|m| m.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), MACHINES.len(), "two machines share a name");
    }

    #[test]
    fn two_gib_machine_asks_for_2g() {
        let joined = args(&VIRT_2G, Path::new("k.img"), None).join(" ");
        assert!(joined.contains("-m 2G"));
        assert!(joined.contains("-cpu cortex-a53"));
        assert!(!joined.contains("virtualization"));
    }

    #[test]
    fn gicv3_machines_ask_for_gic_version_3() {
        let joined = args(&VIRT_V3, Path::new("k.img"), None).join(" ");
        assert!(joined.contains("-machine virt,gic-version=3,highmem-ecam=off "));
        assert!(joined.contains("-cpu cortex-a72"));
        assert!(joined.contains("-m 512M"));
        let joined = args(&VIRT_EL2_V3, Path::new("k.img"), None).join(" ");
        assert!(joined.contains("-machine virt,gic-version=3,highmem-ecam=off,virtualization=on"));
        assert!(joined.contains("-cpu cortex-a53"));
    }

    #[test]
    fn hvf_machines_pin_the_irqchip() {
        let v3 = args(&HVF_V3, Path::new("k.img"), None).join(" ");
        assert!(v3.contains(
            "-machine virt,gic-version=3,highmem-ecam=off -accel hvf,kernel-irqchip=on "
        ));
        let v2 = args(&HVF_V2, Path::new("k.img"), None).join(" ");
        assert!(v2.contains(
            "-machine virt,gic-version=2,highmem-ecam=off -accel hvf,kernel-irqchip=off "
        ));
        for m in [&HVF_V3, &HVF_V2] {
            let a = args(m, Path::new("k.img"), None).join(" ");
            assert!(m.is_hvf());
            assert!(a.contains("-cpu host -m 512M"));
            assert!(!a.contains("virtualization"));
        }
        for m in [&VIRT, &VIRT_EL2, &VIRT_2G, &VIRT_V3, &VIRT_EL2_V3] {
            assert!(!m.is_hvf(), "{}", m.name);
            assert!(
                args(m, Path::new("k.img"), None)
                    .join(" ")
                    .contains("-accel tcg ")
            );
        }
    }

    #[test]
    fn hvf_needs_macos_on_apple_silicon() {
        let accels = "Accelerators supported in QEMU binary:\ntcg\nhvf\n";
        assert_eq!(hvf_host("macos", "aarch64", "1\n", accels), Ok(()));
        for (os, arch) in [
            ("linux", "aarch64"),
            ("macos", "x86_64"),
            ("linux", "x86_64"),
        ] {
            assert!(hvf_host(os, arch, "1\n", accels).is_err(), "{os} {arch}");
        }
        for hv in ["0\n", ""] {
            assert!(hvf_host("macos", "aarch64", hv, accels).is_err(), "{hv:?}");
        }
        let tcg_only = "Accelerators supported in QEMU binary:\ntcg\n";
        assert!(hvf_host("macos", "aarch64", "1\n", tcg_only).is_err());
        assert_eq!(
            hvf_host("macos", "aarch64", "1\n", ""),
            Err("qemu-system-aarch64 did not run".into())
        );
    }

    #[test]
    fn hvf_verdict_accepts_only_the_hole() {
        let hole = format!("TEST {HOLE_TEST} FAIL {HOLE_READS_ZERO}");
        let run = |l: &[&str]| {
            let o = finished(&[l, &exit_panic(1)[..]].concat());
            hvf_verdict(&o, &parse_report(&o.lines))
        };
        let with_hole = ["TEST a ok", &hole, "TESTS DONE total=2 failed=1"];
        assert_eq!(run(&with_hole), Ok(()));
        for reason in [
            "the child faulted twice",
            "the child did not end with a fault",
        ] {
            let other = format!("TEST {HOLE_TEST} FAIL {reason}");
            assert!(run(&["TEST a ok", &other, "TESTS DONE total=2 failed=1"]).is_err());
        }
        assert!(run(&["TEST a FAIL x", &hole, "TESTS DONE total=2 failed=2"]).is_err());
        assert!(run(&["TEST a ok", &hole, "TESTS DONE total=2 failed=2"]).is_err());
        let hole_passes = format!("TEST {HOLE_TEST} ok");
        assert!(run(&["TEST a ok", &hole_passes, "TESTS DONE total=2 failed=0"]).is_err());
        assert!(run(&["TEST a ok", &hole, "TESTS DONE total=3 failed=1"]).is_err());
        assert!(
            run(&[
                "TEST a ok",
                &hole,
                "TESTS DONE total=2 failed=1",
                "KERNEL PANIC: x"
            ])
            .is_err()
        );
        let exits_with_0 = finished(&[&with_hole[..], &exit_panic(0)[..]].concat());
        assert!(hvf_verdict(&exits_with_0, &parse_report(&exits_with_0.lines)).is_err());
    }

    #[test]
    fn number_after_reads_the_first_number() {
        let l = lines(&["boot", "frames     1987 MiB free"]);
        assert_eq!(number_after(&l, "frames "), Some(1987));
    }

    #[test]
    fn number_after_finds_the_prefix_inside_a_line() {
        let l = lines(&["[0.1] frames     12 MiB free"]);
        assert_eq!(number_after(&l, "frames "), Some(12));
    }

    #[test]
    fn number_after_needs_the_prefix_and_a_number() {
        assert_eq!(number_after(&lines(&["boot"]), "frames "), None);
        assert_eq!(number_after(&lines(&["frames none"]), "frames "), None);
    }

    #[test]
    fn backtrace_names_the_fault_accepts_the_elr_with_a_caller_above_it() {
        let l = lines(&[
            "unexpected exception EL1h sync: unknown or undefined instruction (EC 0x0) ESR=0x2000000 ELR=0xffffffffc00017c0 FAR=0x0",
            "backtrace (look up: lldb -b -o 'image lookup -a ADDR' target/stafeto-probe.elf):",
            "  #0  0xffffffffc0001204",
            "  #4  0xffffffffc00017c0",
            "  #5  0xffffffffc0002378",
        ]);
        assert!(backtrace_names_the_fault(&l).is_ok());
    }

    #[test]
    fn backtrace_names_the_fault_rejects_a_missing_elr() {
        let l = lines(&[
            "unexpected exception EL1h sync: ... ELR=0xffffffffc00017c0 FAR=0x0",
            "backtrace (look up: ...):",
            "  #0  0xffffffffc0001204",
            "  #1  0xffffffffc0002438",
        ]);
        assert!(backtrace_names_the_fault(&l).is_err());
    }

    #[test]
    fn backtrace_names_the_fault_rejects_the_elr_as_the_last_frame() {
        let l = lines(&[
            "unexpected exception EL1h sync: ... ELR=0xffffffffc00017c0 FAR=0x0",
            "backtrace (look up: ...):",
            "  #0  0xffffffffc0001204",
            "  #4  0xffffffffc00017c0",
        ]);
        assert!(backtrace_names_the_fault(&l).is_err());
    }

    const NM: &str = "\
ffffffffc0003a0c 0000000000000014 t karch::probe::recurse
ffffffffc00042f0 0000000000000438 T handle_exception
ffffffffc0009000 T __text_end
";

    #[test]
    fn powered_off_needs_an_exit_in_time_with_status_zero() {
        let off = Outcome {
            lines: vec![],
            status: Some(ExitStatus::from_raw(0)),
            timed_out: false,
            stopped_on_marker: false,
            tagged: 0,
        };
        assert!(expect_powered_off(&off).is_ok());
        let failed = Outcome {
            status: Some(ExitStatus::from_raw(1 << 8)),
            ..off.clone()
        };
        assert!(expect_powered_off(&failed).is_err());
        let hung = Outcome {
            status: None,
            timed_out: true,
            ..off
        };
        assert!(expect_powered_off(&hung).is_err());
    }

    #[test]
    fn symbol_range_reads_address_and_size() {
        assert_eq!(
            symbol_range(NM, "handle_exception"),
            Some(0xffff_ffff_c000_42f0..0xffff_ffff_c000_4728)
        );
    }

    #[test]
    fn symbol_range_needs_the_whole_name_and_a_size() {
        assert_eq!(symbol_range(NM, "recurse"), None);
        assert_eq!(symbol_range(NM, "__text_end"), None);
        assert_eq!(symbol_range(NM, "kernel_main"), None);
    }

    const NM_WITH_TEST_MODULES: &str = "\
ffffffffc00042f0 0000000000000438 T handle_exception
ffffffffc0009000 T kernel::attestation::not_a_test_module
ffffffffc0001000 t core::ptr::drop_glue::<kernel::ktest::TestSpace>
ffffffffc0001100 t kernel::ktest::calls::with_used_quota
ffffffffc0001200 t kernel::testpoint::skip_brk
";

    #[test]
    fn test_symbols_finds_ktest_and_testpoint_module_paths() {
        let found = test_symbols(NM_WITH_TEST_MODULES);
        assert_eq!(found.len(), 3);
        assert!(
            found
                .iter()
                .all(|l| l.contains("kernel::ktest") || l.contains("kernel::testpoint"))
        );
    }

    #[test]
    fn test_symbols_ignores_names_that_merely_contain_test() {
        assert!(test_symbols(NM).is_empty());
        assert!(
            test_symbols("ffffffffc0009000 T kernel::attestation::not_a_test_module\n").is_empty()
        );
    }

    const RECURSE: std::ops::Range<u64> = 0xffff_ffff_c000_3a0c..0xffff_ffff_c000_3a20;

    fn overflow_report(elr: &str, frames: &[&str]) -> Vec<String> {
        let mut l = vec![
            "kernel stack overflow: no room for the trap frame at SP 0xffffffffc001fef0"
                .to_string(),
            format!(
                "unexpected exception EL1h sync: data abort in the kernel (EC 0x25) ESR=0x96000047 ELR={elr} FAR=0xffffffffc001ff70"
            ),
            "backtrace (look up: lldb -b -o 'image lookup -a ADDR' target/stafeto-overflow.elf):"
                .to_string(),
        ];
        l.extend(
            frames
                .iter()
                .enumerate()
                .map(|(i, f)| format!("  #{i:<2} {f}")),
        );
        l
    }

    #[test]
    fn overflow_report_accepts_the_elr_in_the_recursion_with_more_of_it_above() {
        let l = overflow_report(
            "0xffffffffc0003a10",
            &[
                "0xffffffffc0004400",
                "0xffffffffc0003a10",
                "0xffffffffc0003a18",
            ],
        );
        assert!(overflow_report_names(&l, RECURSE).is_ok());
    }

    #[test]
    fn overflow_report_rejects_an_elr_outside_the_recursion() {
        let l = overflow_report(
            "0xffffffffc0004400",
            &["0xffffffffc0004400", "0xffffffffc0003a18"],
        );
        assert!(overflow_report_names(&l, RECURSE).is_err());
    }

    #[test]
    fn overflow_report_rejects_an_elr_missing_from_the_backtrace() {
        let l = overflow_report("0xffffffffc0003a10", &["0xffffffffc0003a18"]);
        assert!(overflow_report_names(&l, RECURSE).is_err());
    }

    #[test]
    fn overflow_report_rejects_a_backtrace_that_stops_at_the_elr() {
        let l = overflow_report(
            "0xffffffffc0003a10",
            &[
                "0xffffffffc0004400",
                "0xffffffffc0003a10",
                "0xffffffffc0004800",
            ],
        );
        assert!(overflow_report_names(&l, RECURSE).is_err());
    }

    #[test]
    fn the_gpu_sits_on_the_transport_init_names() {
        // Transport i of `virt` is at 0xa000000 + 0x200 * i, SPI 16 + i
        // (INTID 48 + i): 23 is 0xa002e00 and INTID 71 (its page also covers the empty transports 16 to 22).
        assert_eq!(
            gpu_args(),
            [
                "-device",
                "virtio-gpu-device,bus=virtio-mmio-bus.23,xres=640,yres=400"
            ]
        );
        assert_eq!(0x0a00_0000 + 0x200 * 23, 0x0a00_2e00);
        assert_eq!(48 + 23, 71);
        // The entropy device keeps the last transport, on another page.
        assert_ne!((0x0a00_0000 + 0x200 * 31) / 0x1000, 0x0a00_2e00 / 0x1000);
        // The device goes on a modern transport, as every run has it.
        assert!(ENTROPY.contains(&"virtio-mmio.force-legacy=false"));
    }

    #[test]
    fn the_keyboard_sits_on_the_transport_init_names() {
        // Transport 15 is 0xa001e00 and INTID 63, on a page of its own
        // among the tables' windows: not the display service's (23), not
        // the entropy driver's (31).
        assert!(KEYBOARD.contains(&"virtio-keyboard-device,bus=virtio-mmio-bus.15"));
        assert_eq!(0x0a00_0000 + 0x200 * 15, 0x0a00_1e00);
        assert_eq!(48 + 15, 63);
        assert_ne!(0x0a00_1e00 / 0x1000, 0x0a00_2e00 / 0x1000);
        assert_ne!(0x0a00_1e00 / 0x1000, (0x0a00_0000 + 0x200 * 31) / 0x1000);
    }

    #[test]
    fn el2_args_turn_on_virtualization_on_a_cortex_a53() {
        let a = args(&VIRT_EL2, Path::new("k.img"), Some(Path::new("b.img")));
        let joined = a.join(" ");
        assert!(joined.contains("-machine virt,gic-version=2,highmem-ecam=off,virtualization=on"));
        assert!(joined.contains("-cpu cortex-a53"));
        assert!(joined.contains("-m 512M"));
        assert!(joined.contains("-kernel k.img"));
        assert!(joined.contains("-initrd b.img"));
    }

    #[test]
    fn collects_output_of_a_finished_process() {
        let o = run_until(sh("echo one; echo two"), Duration::from_secs(5), None).unwrap();
        assert!(!o.timed_out && !o.stopped_on_marker);
        assert_eq!(o.lines, ["one", "two"]);
        assert!(o.status.unwrap().success());
    }

    #[test]
    fn child_stdin_is_the_null_device() {
        // QEMU's `-serial stdio` puts a terminal on its stdin into raw mode,
        // and a killed QEMU never restores it, so the child must not inherit
        // the caller's stdin. This catches a regression whenever the test
        // runner's own stdin is not /dev/null, as in a terminal.
        let o = run_until(
            sh("if [ /dev/stdin -ef /dev/null ]; then echo null; else echo inherited; fi"),
            Duration::from_secs(5),
            None,
        )
        .unwrap();
        assert_eq!(o.lines, ["null"]);
    }

    #[test]
    fn a_hang_guard_is_scaled_and_an_exact_wait_is_not() {
        let ten = Duration::from_secs(10);
        assert_eq!(scaled(ten, 1, false), ten);
        assert_eq!(scaled(ten, 3, false), Duration::from_secs(30));
        assert_eq!(scaled(ten, 3, true), ten);
        assert_eq!(scaled(ten, 0, false), ten);
        let inside = exact(|| EXACT_WAITS.with(std::cell::Cell::get));
        assert!(inside);
        assert!(!EXACT_WAITS.with(std::cell::Cell::get));
    }

    #[test]
    fn kills_a_process_that_outlives_the_deadline() {
        let start = Instant::now();
        let o = run_until(
            sh("echo started; exec sleep 10"),
            Duration::from_millis(300),
            None,
        )
        .unwrap();
        assert!(o.timed_out);
        assert!(start.elapsed() < Duration::from_secs(5));
        assert!(expect_stopped_on(&o, "started").is_err());
    }

    #[test]
    fn a_run_with_many_table_lines_gets_a_warning_with_their_number() {
        let table = "service table: 1 kind 28 9834 ticks detail 0 preempts 0".to_owned();
        let few = vec![table.clone(); TABLE_LINES_WARN];
        assert!(table_volume_warning(&few).is_none());
        let many = vec![table; TABLE_LINES_WARN + 1];
        let warning = table_volume_warning(&many).unwrap();
        assert!(
            warning.contains("601 lines") && warning.contains("600"),
            "{warning}"
        );
    }

    /// Init's end line and the probe's last line come in either order: the run stops on the
    /// later of the two and keeps both, leaves out the measures of the services that come
    /// after the first, and waits for neither a third thing nor a line past them.
    #[test]
    fn a_run_waits_for_init_ending_and_the_probes_last_line_in_either_order() {
        assert!(is_init_end_marker("init: posix-pty ended: "));
        assert!(is_init_end_marker("init: tty-probe ended"));
        assert!(!is_init_end_marker("KERNEL PANIC: x"));
        assert!(!is_init_end_marker("posix-pty: ok"));
        let ended = "init: posix-pty ended: exit code 0, not restarted";
        let markers = ["init: posix-pty ended: ", "posix-pty: ok"];
        let o = run_until_all(
            sh(&format!(
                "echo booting; echo 'service step: 1 kind 64 5 ticks'; echo '{ended}'; echo 'service step: 1 kind 64 99999 ticks detail 0 preempts 26'; echo 'ramfs: audit round 1'; sleep 0.2; echo 'posix-pty: ok'; echo 'too late'; exec sleep 10"
            )),
            Duration::from_secs(20),
            &markers,
        )
        .unwrap();
        assert!(o.stopped_on_marker && !o.timed_out);
        assert!(expect_marker(&o, "posix-pty: ok").is_ok());
        assert!(expect_stopped_on(&o, ended).is_ok());
        assert!(
            o.lines
                .iter()
                .any(|l| l == "service step: 1 kind 64 5 ticks")
        );
        assert!(
            !o.lines.iter().any(|l| l.contains("99999")),
            "{:?}",
            o.lines
        );
        assert!(o.lines.iter().any(|l| l == "ramfs: audit round 1"));
        assert!(!o.lines.iter().any(|l| l == "too late"));
        // The other order: the probe's line first.
        let o = run_until_all(
            sh(&format!(
                "echo 'posix-pty: ok'; echo '{ended}'; exec sleep 10"
            )),
            Duration::from_secs(20),
            &markers,
        )
        .unwrap();
        assert!(expect_marker(&o, "posix-pty: ok").is_ok());
        assert!(expect_stopped_on(&o, ended).is_ok());
        // A run in which one never comes times out.
        let o = run_until_all(
            sh("echo 'posix-pty: ok'; exec sleep 10"),
            Duration::from_secs(1),
            &markers,
        )
        .unwrap();
        assert!(o.timed_out && !o.stopped_on_marker);
    }

    #[test]
    fn stops_on_the_marker() {
        let start = Instant::now();
        let o = run_until(
            sh("echo booting; echo 'KERNEL PANIC: no device tree'; exec sleep 10"),
            Duration::from_secs(20),
            Some("no device tree"),
        )
        .unwrap();
        assert!(o.stopped_on_marker && !o.timed_out);
        assert!(start.elapsed() < Duration::from_secs(5));
        assert!(expect_marker(&o, "no device tree").is_ok());
    }

    /// Spec 13.4, 15.2: init lives on, so a run of the normal build and
    /// of init's test table ends when xtask stops QEMU on its line; such a
    /// run has no exit status. A run that was not stopped, stopped on
    /// another line or with a panic in it fails.
    #[test]
    fn a_run_stopped_on_its_line_needs_no_exit_status() {
        let stopped = |l: &[&str]| Outcome {
            lines: lines(l),
            status: None,
            timed_out: false,
            stopped_on_marker: true,
            tagged: 0,
        };
        let started = stopped(&["boot complete", "init: services started"]);
        assert_eq!(
            expect_stopped_on(&started, "init: services started"),
            Ok(())
        );
        assert!(expect_stopped_on(&started, "services started").is_err());
        assert!(expect_stopped_on(&started, "boot complete").is_err());
        let off = Outcome {
            status: Some(ExitStatus::from_raw(0)),
            stopped_on_marker: false,
            tagged: 0,
            ..started.clone()
        };
        assert!(expect_stopped_on(&off, "init: services started").is_err());
        let failed_end = Outcome {
            lines: lines(&[
                "probe: step 3",
                "init: probe ended: exit code 20",
                "probe: late",
            ]),
            stopped_on_marker: false,
            ..off.clone()
        };
        let message = expect_stopped_on(&failed_end, "init: probe ended: exit code 0").unwrap_err();
        assert!(
            message.contains("the end line it got: \"init: probe ended: exit code 20\""),
            "{message}"
        );
        let plain_end = Outcome {
            lines: lines(&["boot complete", "last words"]),
            ..failed_end.clone()
        };
        let message = expect_stopped_on(&plain_end, "init: probe ended: exit code 0").unwrap_err();
        assert!(
            message.contains("the end line it got: \"last words\""),
            "{message}"
        );
        let panicked = stopped(&["KERNEL PANIC: boom", "init: services started"]);
        assert!(expect_stopped_on(&panicked, "init: services started").is_err());
        let judge = |o: &Outcome| counted_verdict(o, &parse_report(&o.lines), None);
        let done = stopped(&["TEST a ok", "TESTS DONE total=1 failed=0"]);
        assert_eq!(judge(&done), Ok(()));
        let failed = stopped(&["TEST a FAIL x", "TESTS DONE total=1 failed=1"]);
        assert!(judge(&failed).is_err());
        let crashed = stopped(&[
            "TEST a ok",
            "KERNEL PANIC: boom",
            "TESTS DONE total=1 failed=0",
        ]);
        assert!(judge(&crashed).is_err());
        let exit = Outcome {
            stopped_on_marker: false,
            tagged: 0,
            ..done.clone()
        };
        assert!(judge(&exit).is_err());
    }

    #[test]
    fn survives_non_utf8_output() {
        let start = Instant::now();
        let o = run_until(
            sh("printf 'bad \\377 byte\\n'; echo after; exec sleep 10"),
            Duration::from_millis(300),
            None,
        )
        .unwrap();
        assert!(o.timed_out);
        assert!(start.elapsed() < Duration::from_secs(5));
        assert!(o.lines.iter().any(|l| l.starts_with("bad ")));
        assert!(o.lines.iter().any(|l| l == "after"));
    }

    #[test]
    fn marker_must_appear() {
        let o = Outcome {
            lines: vec!["booting".into()],
            status: None,
            timed_out: true,
            stopped_on_marker: false,
            tagged: 0,
        };
        assert!(expect_marker(&o, "no device tree").is_err());
    }

    fn lines(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn report_collects_passes_failures_and_total() {
        let r = parse_report(&lines(&[
            "stafeto 0.1.0 booting",
            "TEST a ok",
            "TEST b FAIL memory is not 512 MiB",
            "TESTS DONE failed=1",
        ]));
        assert_eq!(r.passed, ["a"]);
        assert_eq!(
            r.failed,
            [("b".to_string(), "memory is not 512 MiB".to_string())]
        );
        assert_eq!(r.done, Some(1));
    }

    #[test]
    fn a_skipped_test_counts_and_says_why() {
        let r = parse_report(&lines(&[
            "TEST a ok",
            "TEST b skipped: needs 2 CPUs",
            "TEST c skipped: needs an ITS",
            "TESTS DONE total=3 failed=0",
        ]));
        assert_eq!(r.passed, ["a"]);
        assert_eq!(r.skipped.len(), 2);
        assert_eq!(r.done, Some(0));
        assert_eq!(
            skipped_for_cpus(&lines(&[
                "TEST b skipped: needs 2 CPUs",
                "TEST c skipped: needs an ITS"
            ])),
            ["b (needs 2 CPUs)"]
        );
    }

    #[test]
    fn verdict_accepts_a_clean_run() {
        let o = Outcome {
            lines: lines(&["TEST a ok", "TESTS DONE failed=0"]),
            status: Some(ExitStatus::from_raw(0)),
            timed_out: false,
            stopped_on_marker: false,
            tagged: 0,
        };
        assert!(verdict(&o, &parse_report(&o.lines), None).is_ok());
    }

    #[test]
    fn verdict_rejects_failures_hangs_crashes_and_empty_runs() {
        let base = Outcome {
            lines: vec![],
            status: Some(ExitStatus::from_raw(0)),
            timed_out: false,
            stopped_on_marker: false,
            tagged: 0,
        };
        let with = |l: &[&str]| Outcome {
            lines: lines(l),
            ..base.clone()
        };
        let failed = with(&["TEST a FAIL x", "TESTS DONE failed=1"]);
        assert!(verdict(&failed, &parse_report(&failed.lines), None).is_err());
        let hung = Outcome {
            timed_out: true,
            status: None,
            ..with(&["TEST a ok"])
        };
        assert!(verdict(&hung, &parse_report(&hung.lines), None).is_err());
        let crashed = with(&["TEST a ok", "KERNEL PANIC: boom"]);
        assert!(verdict(&crashed, &parse_report(&crashed.lines), None).is_err());
        let empty = with(&["TESTS DONE failed=0"]);
        assert!(verdict(&empty, &parse_report(&empty.lines), None).is_err());
        let bad_status = Outcome {
            status: Some(ExitStatus::from_raw(1 << 8)),
            ..with(&["TEST a ok", "TESTS DONE failed=0"])
        };
        assert!(verdict(&bad_status, &parse_report(&bad_status.lines), None).is_err());
    }

    /// Spec 14: a run that timed out fails with a text that says so and
    /// gives its last lines, the ten last and no other.
    #[test]
    fn verdict_names_a_hang() {
        let mut shown: Vec<String> = (1..=12).map(|i| format!("TEST t{i} ok")).collect();
        shown.push("init: services started".into());
        let hung = Outcome {
            lines: shown.clone(),
            status: None,
            timed_out: true,
            stopped_on_marker: false,
            tagged: 0,
        };
        let why = verdict(&hung, &parse_report(&hung.lines), None).unwrap_err();
        assert!(why.contains("timed out"), "{why}");
        assert!(why.contains("init: services started"), "{why}");
        assert!(
            why.contains("TEST t4 ok") && !why.contains("TEST t3 ok"),
            "{why}"
        );
    }

    /// A run with failed tests fails with a text that names each of them
    /// and its reason.
    #[test]
    fn verdict_names_the_failed_tests() {
        let o = finished(&[
            "TEST a ok",
            "TEST window_is_checked FAIL the page was open",
            "TEST b ok",
            "TEST log_counts_what_it_lost FAIL 5 lost, 6 expected",
            "TESTS DONE total=4 failed=2",
        ]);
        let why = verdict(&o, &parse_report(&o.lines), None).unwrap_err();
        for named in [
            "2 test(s) failed",
            "window_is_checked",
            "the page was open",
            "log_counts_what_it_lost",
            "5 lost, 6 expected",
        ] {
            assert!(why.contains(named), "{named:?} is not in {why}");
        }
        assert!(!why.contains("\"a\""), "{why}");
    }

    /// The output of a shell dialog: the prompt, a command's echo and its
    /// answer, the next prompt.
    const DIALOG: &[u8] =
        b"boot complete\r\nstafeto> echo hello stafeto\r\nhello stafeto\r\nstafeto> ";

    /// A screen of `vi` with no newline (#1863): the searches of a wait look at each byte about
    /// once, however many pieces it comes in.
    #[test]
    fn a_screen_with_no_newline_is_looked_at_once() {
        const PIECES: usize = 20_000;
        let mut t = Transcript::new(&[]);
        for _ in 0..PIECES {
            t.extend(b"\x1b[3;1Hline    ");
            assert_eq!(t.line_end(0), None);
            assert!(!t.find("' 301L, "));
        }
        let all = t.bytes.len();
        assert!(t.looked <= 4 * all, "{} of {all}", t.looked);
        t.extend(b"'/data/s.txt' 301L, 1505C\r\n");
        assert!(t.find("' 301L, "));
        assert_eq!(t.line_end(0), Some(t.bytes.len() - 1));
        assert_eq!(t.line_end(t.bytes.len()), None);
    }

    /// A text that comes in two pieces is found at every place of the cut, one that comes twice
    /// is found twice, and a search for another text starts after the last one found.
    #[test]
    fn a_text_cut_in_two_pieces_is_found() {
        let text = b"ab301L, cd";
        for cut in 0..=text.len() {
            let mut t = Transcript::new(&text[..cut]);
            let early = t.find("301L, ");
            assert_eq!(early, cut >= 8);
            t.extend(&text[cut..]);
            assert!(early || t.find("301L, "), "cut at {cut}");
            assert!(!t.find("301L, "));
            assert!(!t.find("ab"));
            assert!(t.find("cd"));
            t.extend(b"301L, ");
            assert!(t.find("301L, "));
        }
    }

    /// Spec 14: the answer to a command is looked for after the command
    /// was typed, so its echo and what came before do not count.
    #[test]
    fn an_answer_is_looked_for_after_its_command() {
        let mut t = Transcript::new(DIALOG);
        assert!(t.find("stafeto> "));
        assert!(t.find("echo hello stafeto\r\n"));
        assert_eq!(
            t.find_line(|l| l == "hello stafeto"),
            Some("hello stafeto".into())
        );
        assert!(t.find("stafeto> "));
        // With no answer, the echo of the command does not pass for it.
        let unanswered = b"stafeto> echo hello stafeto\r\nstafeto> ";
        let mut t = Transcript::new(unanswered);
        assert!(t.find("echo hello stafeto\r\n"));
        assert!(!t.find("hello stafeto"));
        assert_eq!(t.find_line(|l| l.ends_with("hello stafeto")), None);
        // A line that starts before the text found is no whole line after
        // it.
        let mut t = Transcript::new(b"up 1.5 s\r\nup 2.0 s\r\n");
        assert!(t.find("up 1"));
        assert_eq!(
            t.find_line(|l| l.starts_with("up ")),
            Some("up 2.0 s".into())
        );
    }

    /// Spec 14: the prompt comes with no newline after it and is found all
    /// the same; the lines end with it.
    #[test]
    fn a_prompt_needs_no_newline() {
        let mut t = Transcript::new(DIALOG);
        assert!(t.find("hello stafeto\r\nstafeto> "));
        assert!(!t.find("stafeto> "), "one prompt is found once");
        assert_eq!(t.find_line(|_| true), None);
        assert_eq!(
            t.lines(),
            [
                "boot complete",
                "stafeto> echo hello stafeto",
                "hello stafeto",
                "stafeto> "
            ]
        );
    }

    /// Each line of a run echoes as it ends, with no CR (spec 14); the
    /// lines of the outcome have none either.
    #[test]
    fn echo_drops_the_carriage_return() {
        let echoed = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let sink = std::rc::Rc::clone(&echoed);
        let echo = Box::new(move |line: &str| sink.borrow_mut().push(line.to_string()));
        let script = sh("printf 'one\\r\\ntwo\\r\\nprompt> '");
        let mut run = Run::start_with(script, Input::Null, echo).unwrap();
        run.expect("prompt> ", Duration::from_secs(5)).unwrap();
        let o = run.stop();
        assert_eq!(*echoed.borrow(), ["one", "two", "prompt> "]);
        assert_eq!(o.lines, ["one", "two", "prompt> "]);
    }

    /// A run that goes out of scope with no `stop`, as on an early `?`, ends its child.
    #[test]
    fn a_dropped_run_ends_its_child() {
        let mut child = Command::new("sleep");
        child.arg("60");
        let run = Run::start_with(child, Input::Null, Box::new(|_| {})).unwrap();
        let pid = run.child.id().to_string();
        let alive = || {
            Command::new("kill")
                .args(["-0", &pid])
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success()
        };
        assert!(alive());
        drop(run);
        assert!(!alive());
    }

    /// A run's lines come rejoined from `Run::lines` and the outcome, and `expect_seen` finds
    /// the end line of init that came before the last line of the probe as well as after it.
    #[test]
    fn a_run_gives_rejoined_lines_and_expect_seen_is_order_free() {
        let script = sh(
            "printf 'probe: a long linservice step: 1 kind 2 3 ticks detail 0\\ne that was cut\\n'; \
             printf 'init: probe ended: exit code 0\\nprobe: ok\\n'",
        );
        let mut run = Run::start_with(script, Input::Null, Box::new(|_| {})).unwrap();
        run.expect("probe: ok", Duration::from_secs(5)).unwrap();
        run.expect_seen("init: probe ended: exit code 0", Duration::from_secs(5))
            .unwrap();
        run.expect_seen("probe: a long line that was cut", Duration::from_secs(5))
            .unwrap();
        let o = run.stop();
        assert_eq!(o.lines[0], "service step: 1 kind 2 3 ticks detail 0");
        assert!(
            o.lines
                .contains(&"probe: a long line that was cut".to_owned())
        );
    }

    /// A run stopped at its marker with a line still open: the report of the decoder survives the
    /// cut at the marker and stands in front of the marker's line, which stays the last.
    #[test]
    fn a_line_left_open_at_the_marker_is_reported_and_the_marker_stays_last() {
        // A first piece of three bytes (mark 0x1C, identifier ABC, length byte 0x43), then the
        // marker's line.
        let o = run_until(
            sh("printf 'before\\n\\034ABCCxyz'; printf 'the marker\\n'; sleep 5"),
            Duration::from_secs(20),
            Some("the marker"),
        )
        .unwrap();
        assert!(o.stopped_on_marker, "{:?}", o.lines);
        assert_eq!(o.lines.last().map(String::as_str), Some("the marker"));
        let report: Vec<_> = o
            .lines
            .iter()
            .filter(|l| l.contains("never got its last piece"))
            .collect();
        assert_eq!(report.len(), 1, "{:?}", o.lines);
        assert!(report[0].contains("xyz"), "{}", report[0]);
    }

    /// Every run of every image with layers: the line of ramfs that says a
    /// layer was left out fails the run when it ends, whatever the probe asks.
    #[test]
    #[should_panic(expected = "a layer of the image was not attached")]
    fn a_layer_the_service_left_out_fails_the_run() {
        let mut run = Run::start(
            sh("echo 'ramfs: layer a.stpkg: entry 3: the path is taken, not attached'; exec cat"),
            Input::Pipe,
        )
        .unwrap();
        run.expect("attached\n", Duration::from_secs(5)).unwrap();
        run.stop();
    }

    /// Every run of every image: the driver's line about a missed wake of the log fails the run.
    #[test]
    fn a_missed_log_wake_fails_every_run() {
        let lines = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            missed_log_wake(&lines(&[
                "uart: the kernel log wake is not available (InvalidArgs)"
            ])),
            None
        );
        assert_eq!(missed_log_wake(&[]), None);
        let m = missed_log_wake(&lines(&[
            "init: services started",
            "uart: log wake missed 3 records",
        ]))
        .unwrap();
        assert!(m.contains("uart: log wake missed 3 records"), "{m}");
        assert!(missed_log_wake(&lines(&["uart: log wake missinit: x"])).is_some());
    }

    /// Every run of every image: a program that says its budget was refused fails the run when it
    /// ends, whatever the probe asks, with the program and the budget named.
    #[test]
    fn a_refused_budget_fails_every_run_and_names_the_program() {
        let lines = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            refused_budget(&lines(&["uart: serve runs under its budget"])),
            None
        );
        assert_eq!(refused_budget(&[]), None);
        let m = refused_budget(&lines(&[
            "init: services started",
            "uart: the budget of serve is refused: InvalidArgs",
        ]))
        .unwrap();
        assert!(m.contains("`serve`") && m.contains("`uart`"), "{m}");
        // A line another program cut at the console still counts.
        assert!(
            refused_budget(&lines(&[
                "uart: the budget of serve is refinit: uart ended"
            ]))
            .is_some()
        );
        let mut run = Run::start(
            sh("echo 'virtio-console: the budget of serve is refused: InvalidArgs'; exec cat"),
            Input::Pipe,
        )
        .unwrap();
        run.expect("refused", Duration::from_secs(5)).unwrap();
        let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run.stop()));
        let err = ended.unwrap_err();
        let text = err
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| err.downcast_ref::<&str>().map(|s| (*s).to_owned()))
            .unwrap();
        assert!(
            text.contains("`virtio-console`") && text.contains("`serve`"),
            "{text}"
        );
        // A run without the line stops quietly.
        let mut run = Run::start(sh("echo ready; exec cat"), Input::Pipe).unwrap();
        run.expect("ready\n", Duration::from_secs(5)).unwrap();
        run.stop();
    }

    /// Spec 14: `stop` kills the child and joins the thread that reads
    /// it, whose pipe the kill closed; a line typed into the pipe of its
    /// stdin comes back from `cat`.
    #[test]
    fn stopping_a_run_joins_its_reader() {
        let start = Instant::now();
        let mut run = Run::start(sh("echo ready; exec cat"), Input::Pipe).unwrap();
        run.expect("ready\n", Duration::from_secs(5)).unwrap();
        run.send("ping").unwrap();
        run.expect("ping\r", Duration::from_secs(5)).unwrap();
        let ended = Arc::clone(&run.ended);
        assert!(!ended.load(Ordering::Acquire), "cat still runs");
        let o = run.stop();
        assert!(ended.load(Ordering::Acquire), "the reader was not joined");
        assert_eq!(o.lines, ["ready", "ping"]);
        assert!(!o.timed_out && !o.stopped_on_marker && o.status.is_none());
        assert!(start.elapsed() < Duration::from_secs(5));
        // A run with /dev/null on its stdin has nothing to type into.
        let mut quiet = Run::start(sh("exec cat"), Input::Null).unwrap();
        assert!(quiet.send("x").is_err());
        let _ = quiet.stop();
    }

    #[test]
    fn verdict_needs_the_tests_done_line() {
        let cut = finished(&["TEST a ok", "TEST b ok"]);
        assert!(verdict(&cut, &parse_report(&cut.lines), None).is_err());
        let done = finished(&["TEST a ok", "TEST b ok", "TESTS DONE failed=0"]);
        assert!(verdict(&done, &parse_report(&done.lines), None).is_ok());
    }

    /// A panic powers the machine off with status 0 (spec 14), so only its
    /// line tells it from a clean end.
    #[test]
    fn verdict_rejects_a_panic_after_the_report() {
        for panic in [
            "KERNEL PANIC: panicked at kernel/src/ktest.rs:1:1:",
            "KERNEL PANIC while panicking; parking",
        ] {
            let o = finished(&["TEST a ok", "TESTS DONE failed=0", "", panic]);
            assert!(
                verdict(&o, &parse_report(&o.lines), None).is_err(),
                "{panic}"
            );
        }
    }

    fn finished(l: &[&str]) -> Outcome {
        Outcome {
            lines: lines(l),
            status: Some(ExitStatus::from_raw(0)),
            timed_out: false,
            stopped_on_marker: false,
            tagged: 0,
        }
    }

    /// The lines the kernel prints when init exits with `code` (spec
    /// 7.9): an empty line, the panic with its place, the message, and
    /// the start of the backtrace.
    fn exit_panic(code: u64) -> [&'static str; 4] {
        let exit = match code {
            0 => "init exited with code 0",
            1 => "init exited with code 1",
            2 => "init exited with code 2",
            _ => panic!("no line for code {code}"),
        };
        [
            "",
            "KERNEL PANIC: panicked at kernel/src/process/mod.rs:724:42:",
            exit,
            "backtrace (look up: lldb -b -o 'image lookup -a ADDR' target/stafeto.elf):",
        ]
    }

    const BANNER: &str = "stafeto 0.5.0 booting";

    /// Spec 7.9: init's exit with INIT_END_OFF ends the run with its line
    /// and no panic; a panic, a missing line, a double line, a hang and a
    /// bad status each fail it.
    #[test]
    fn system_off_is_judged_by_its_line() {
        let good = finished(&[BANNER, SYSTEM_OFF_LINE]);
        assert_eq!(expect_system_off(&good), Ok(()));
        assert!(expect_system_off(&finished(&[BANNER])).is_err());
        assert!(expect_system_off(&finished(&[SYSTEM_OFF_LINE, SYSTEM_OFF_LINE])).is_err());
        assert!(expect_system_off(&finished(&[SYSTEM_OFF_LINE, "", "KERNEL PANIC: x"])).is_err());
        let exited = finished(&[SYSTEM_OFF_LINE, "init exited with code 0"]);
        assert!(expect_system_off(&exited).is_err());
        let failing = Outcome {
            status: Some(ExitStatus::from_raw(1 << 8)),
            ..good.clone()
        };
        assert!(expect_system_off(&failing).is_err());
        let hung = Outcome {
            status: None,
            timed_out: true,
            ..good
        };
        assert!(expect_system_off(&hung).is_err());
    }

    #[test]
    fn a_line_shown_before_the_stop_does_not_come_again_before_system_off() {
        let l = |v: &[&str]| lines(v);
        let stopped = "init: stopping uart";
        let good = l(&[
            "a",
            "power: button",
            "init: stopping uart",
            "late",
            SYSTEM_OFF_LINE,
        ]);
        assert!(expect_no_replay_at_the_end(&good, stopped).is_ok());
        let replay = l(&[
            "a",
            "power: button",
            "init: stopping uart",
            "a",
            SYSTEM_OFF_LINE,
        ]);
        assert!(
            expect_no_replay_at_the_end(&replay, stopped)
                .unwrap_err()
                .contains("\"a\"")
        );
        let lost = l(&[
            "a",
            "init: stopping uart",
            "[kernel log: 3 records lost]",
            "",
            SYSTEM_OFF_LINE,
        ]);
        assert!(expect_no_replay_at_the_end(&lost, stopped).is_ok());
        assert!(expect_no_replay_at_the_end(&l(&["a", SYSTEM_OFF_LINE]), stopped).is_err());
        assert!(expect_no_replay_at_the_end(&l(&["init: stopping uart"]), stopped).is_err());
        let after = l(&["a", "init: stopping uart", SYSTEM_OFF_LINE, "a"]);
        assert!(expect_no_replay_at_the_end(&after, stopped).is_ok());
    }

    /// The marks of a stop must come in their order, each after the one before.
    #[test]
    fn marks_are_found_in_their_order() {
        let l = |v: &[&str]| lines(v);
        let run = l(&["a 1", "b 2", "c 3", "b 4"]);
        assert_eq!(expect_in_order(&run, &["a", "b", "c"]), Ok(()));
        assert_eq!(expect_in_order(&run, &["a", "c", "b"]), Ok(()));
        assert!(expect_in_order(&run, &["c", "a"]).is_err());
        assert!(expect_in_order(&run, &["b", "b", "b"]).is_err());
        assert!(expect_in_order(&run, &["z"]).is_err());
        assert_eq!(expect_in_order(&run, &[]), Ok(()));
    }

    /// Spec 7.9: a reset shows the line between two banners.
    #[test]
    fn system_reset_is_judged_by_its_line_and_the_next_boot() {
        let l = |v: &[&str]| lines(v);
        assert_eq!(
            expect_system_reset(&l(&[BANNER, SYSTEM_RESET_LINE, BANNER])),
            Ok(())
        );
        assert_eq!(
            expect_system_reset(&l(&[
                BANNER,
                "x",
                SYSTEM_RESET_LINE,
                "y",
                BANNER,
                SYSTEM_RESET_LINE
            ])),
            Ok(())
        );
        // No second boot: the machine hung or powered off.
        assert!(expect_system_reset(&l(&[BANNER, SYSTEM_RESET_LINE])).is_err());
        // The off line is another end.
        assert!(expect_system_reset(&l(&[BANNER, SYSTEM_OFF_LINE, BANNER])).is_err());
        // A banner only after the line, none before it.
        assert!(expect_system_reset(&l(&[SYSTEM_RESET_LINE, BANNER])).is_err());
        assert!(
            expect_system_reset(&l(&[BANNER, SYSTEM_RESET_LINE, BANNER, "KERNEL PANIC: x"]))
                .is_err()
        );
        assert!(is_banner(BANNER));
        assert!(!is_banner("init: stafeto booting soon"));
    }

    /// A report of one passed test, then `after`.
    fn run_of(after: &[&str]) -> Outcome {
        finished(&[&["TEST a ok", "TESTS DONE total=1 failed=0"][..], after].concat())
    }

    /// Spec 7.9, 15.2: the test init ends its run with its exit, a panic
    /// whose next line names the code, and a run with the code expected
    /// passes; another code, a machine that did not power itself off, or
    /// a hang fails it.
    #[test]
    fn init_exit_ends_a_run_with_its_code() {
        let judge = |o: &Outcome, code| counted_verdict(o, &parse_report(&o.lines), Some(code));
        let exits = run_of(&exit_panic(0));
        assert_eq!(judge(&exits, 0), Ok(()));
        assert!(judge(&exits, 1).is_err());
        assert_eq!(judge(&run_of(&exit_panic(1)), 1), Ok(()));
        assert!(judge(&run_of(&exit_panic(2)), 0).is_err());
        let failing = Outcome {
            status: Some(ExitStatus::from_raw(1 << 8)),
            ..exits.clone()
        };
        assert!(judge(&failing, 0).is_err());
        let hung = Outcome {
            status: None,
            timed_out: true,
            ..exits.clone()
        };
        assert!(judge(&hung, 0).is_err());
    }

    /// Spec 7.9, 14: only the panic of init's exit ends a run. A panic of
    /// another kind, a second panic after the exit, and a panic that ends
    /// the kernel tests (no exit expected) each fail the run.
    #[test]
    fn another_panic_still_fails_a_run() {
        let judge = |o: &Outcome, exit| counted_verdict(o, &parse_report(&o.lines), exit);
        let other = run_of(&[
            "",
            "KERNEL PANIC: panicked at kernel/src/sched.rs:1:1:",
            "no thread to run",
        ]);
        assert!(judge(&other, Some(0)).is_err());
        let twice = run_of(
            &[
                &exit_panic(0)[..],
                &["KERNEL PANIC while panicking; parking"],
            ]
            .concat(),
        );
        assert!(judge(&twice, Some(0)).is_err());
        assert!(judge(&run_of(&exit_panic(0)), None).is_err());
    }

    /// Spec 7.9: a run with no report ends with init's exit after its
    /// own line, and only a machine that powered itself off in time
    /// passes.
    #[test]
    fn init_exit_is_judged_after_its_line() {
        let refused = "init: table refused: the connections make a cycle: a -> b -> a";
        let run = finished(&[&[refused][..], &exit_panic(2)].concat());
        let after = "init: table refused: ";
        assert_eq!(expect_init_exit(&run, after, 2), Ok(()));
        assert!(expect_init_exit(&run, after, 0).is_err());
        assert!(expect_init_exit(&run, "init: services started", 2).is_err());
        let early = finished(&[&exit_panic(2)[..], &[refused]].concat());
        assert!(expect_init_exit(&early, after, 2).is_err());
        let failing = Outcome {
            status: Some(ExitStatus::from_raw(1 << 8)),
            ..run.clone()
        };
        assert!(expect_init_exit(&failing, after, 2).is_err());
        let hung = Outcome {
            status: None,
            timed_out: true,
            ..run.clone()
        };
        assert!(expect_init_exit(&hung, after, 2).is_err());
    }

    /// Spec 15.2: the exit ends a run only after the report; a panic
    /// before `TESTS DONE`, or with no `TESTS DONE` at all, fails it.
    #[test]
    fn a_panic_before_tests_done_fails_the_run() {
        let judge = |o: &Outcome| counted_verdict(o, &parse_report(&o.lines), Some(0));
        let early = finished(
            &[
                &["TEST a ok"][..],
                &exit_panic(0),
                &["TESTS DONE total=1 failed=0"],
            ]
            .concat(),
        );
        assert!(judge(&early).is_err());
        let cut = finished(&[&["TEST a ok"][..], &exit_panic(0)].concat());
        assert!(judge(&cut).is_err());
    }

    #[test]
    fn report_reads_the_total_of_a_counted_run() {
        let r = parse_report(&lines(&["TEST a ok", "TESTS DONE total=2 failed=1"]));
        assert_eq!((r.total, r.done), (Some(2), Some(1)));
        let uncounted = parse_report(&lines(&["TESTS DONE failed=0"]));
        assert_eq!((uncounted.total, uncounted.done), (None, Some(0)));
    }

    #[test]
    fn counted_verdict_needs_every_test_once() {
        let clean = finished(&["TEST a ok", "TEST b ok", "TESTS DONE total=2 failed=0"]);
        assert!(counted_verdict(&clean, &parse_report(&clean.lines), None).is_ok());
        let lost = finished(&["TEST a ok", "TESTS DONE total=2 failed=0"]);
        assert!(counted_verdict(&lost, &parse_report(&lost.lines), None).is_err());
        let twice = finished(&["TEST a ok", "TEST a ok", "TESTS DONE total=2 failed=0"]);
        assert!(counted_verdict(&twice, &parse_report(&twice.lines), None).is_err());
        let uncounted = finished(&["TEST a ok", "TESTS DONE failed=0"]);
        assert!(counted_verdict(&uncounted, &parse_report(&uncounted.lines), None).is_err());
        let failed = finished(&["TEST a ok", "TEST b FAIL x", "TESTS DONE total=2 failed=1"]);
        assert!(counted_verdict(&failed, &parse_report(&failed.lines), None).is_err());
    }

    #[test]
    fn a_line_must_match_whole() {
        let o = finished(&["TEST a ok", "\u{0}debug_write stops at its length###"]);
        assert!(expect_line(&o, "TEST a ok").is_ok());
        assert!(expect_line(&o, "TEST a").is_err());
        assert!(expect_line(&o, "debug_write stops at its length").is_err());
    }

    #[test]
    fn a_probe_line_is_found_among_whole_service_lines() {
        let line = "store-probe: refused TOO_LONG, the receipt is gone, nothing changed";
        let o = finished(&[
            "service wait: 15 kind 64 3480 ticks of 23806",
            line,
            "entropy: seeded from the boot page (32 bytes)",
        ]);
        assert!(expect_line(&o, line).is_ok());
        // A line cut by another writer's bytes is not the line.
        let cut = finished(&[
            "store-probe: refused TOO_LONG, the receipt is gone, nothing chanservice wait: 15 kind 64",
        ]);
        assert!(expect_line(&cut, line).is_err());
    }

    /// A guest that prints a burst of lines (200000, about 7 MB) and never the awaited line, and
    /// then keeps silent (a service starved under a flood, with its neighbours' lines still
    /// coming): the wait ends at its deadline however
    /// much output is queued, and does not rescan the lines it has seen (a rescan per piece made
    /// the reader slower than the output, so that the queue was never empty and no deadline
    /// came).
    #[test]
    fn a_wait_for_a_line_ends_at_its_deadline_in_a_stream_of_other_lines() {
        let mut run = Run::start_with(
            sh("yes 'net: bells tx 251 frames 501' | head -n 200000; exec sleep 30"),
            Input::Null,
            Box::new(|_| {}),
        )
        .unwrap();
        let start = Instant::now();
        let r = run.expect_line(
            "a second of the loop",
            |l| l.contains("spin sec "),
            Duration::from_secs(2),
        );
        let took = start.elapsed();
        let _ = run.stop();
        let e = r.unwrap_err();
        assert!(
            e.contains("timed out waiting for a second of the loop"),
            "{e}"
        );
        assert!(took < Duration::from_secs(4), "{took:?}");
    }
    #[test]
    fn a_marker_glued_into_another_line_is_counted_and_the_line_joined() {
        let lines: Vec<String> = [
            "gpu: screen released",
            "comp-probe: OPEN is BUSY while a closed window's mapping isgpu: screen released",
            " kept",
            "comp-probe: ok",
        ]
        .map(String::from)
        .to_vec();
        let got = unglued(&lines, "gpu: screen released");
        assert_eq!(
            got.iter().filter(|l| *l == "gpu: screen released").count(),
            2
        );
        assert!(got.contains(
            &"comp-probe: OPEN is BUSY while a closed window's mapping is kept".to_string()
        ));
        assert_eq!(unglued(&got, "gpu: screen released"), got);
    }
}

#[cfg(test)]
mod gpu_trace_tests {
    use super::*;

    const SAMPLE: &str = "\
12345@1700000000.1:virtio_gpu_cmd_set_scanout id 0, res 0x1, w 640, h 400, x 0, y 0
12345@1700000000.2:virtio_gpu_update_cursor scanout 0, x 10, y 20, update, res 0x3
12345@1700000000.3:virtio_gpu_update_cursor scanout 0, x 30, y 40, move, res 0x0
12345@1700000000.4:virtio_gpu_cmd_set_scanout id 0, res 0x2, w 640, h 400, x 0, y 0
12345@1700000000.5:virtio_gpu_cmd_res_flush res 0x2, w 640, h 400, x 0, y 0
";

    #[test]
    fn the_lines_of_the_two_events_are_read_in_order() {
        let events = parse_gpu_trace(SAMPLE).expect("events");
        assert_eq!(
            events,
            [
                GpuTrace::Scanout {
                    id: 0,
                    res: 1,
                    w: 640,
                    h: 400,
                    x: 0,
                    y: 0
                },
                GpuTrace::Cursor {
                    update: true,
                    x: 10,
                    y: 20,
                    res: 3
                },
                GpuTrace::Cursor {
                    update: false,
                    x: 30,
                    y: 40,
                    res: 0
                },
                GpuTrace::Scanout {
                    id: 0,
                    res: 2,
                    w: 640,
                    h: 400,
                    x: 0,
                    y: 0
                },
            ]
        );
    }

    #[test]
    fn an_empty_file_or_one_with_other_lines_says_why() {
        assert!(
            parse_gpu_trace("")
                .unwrap_err()
                .contains("another trace backend")
        );
        assert!(parse_gpu_trace("12@1.2:other_event a 1\n").is_err());
        // A cursor line with neither word, or a broken number, is passed over.
        assert!(
            parse_gpu_trace("1:virtio_gpu_update_cursor scanout 0, x 1, y 2, res 0x3\n").is_err()
        );
        assert!(
            parse_gpu_trace("1:virtio_gpu_update_cursor scanout 0, x q, y 2, move, res 0x3\n")
                .is_err()
        );
    }

    #[test]
    fn the_arguments_enable_both_events_and_name_the_file() {
        let args = gpu_trace(Path::new("/tmp/t.log"));
        assert!(args.contains(&"enable=virtio_gpu_update_cursor".to_owned()));
        assert!(args.contains(&"enable=virtio_gpu_cmd_set_scanout".to_owned()));
        assert!(!args.contains(&"-d".to_owned()));
        let at = args.iter().position(|a| a == "-D").expect("-D");
        assert_eq!(args[at + 1], "/tmp/t.log");
    }
}

#[cfg(test)]
mod screen_tests {
    use super::*;
    use proto_gpu::Mode;

    #[test]
    fn a_screen_is_width_x_height_within_the_bounds() {
        assert_eq!(parse_screen("640x400"), Ok(Mode::DEFAULT));
        assert_eq!(parse_screen("1024x768"), Ok(Mode::new(1024, 768)));
        assert_eq!(parse_screen("480x480"), Ok(Mode::new(480, 480)));
        assert_eq!(parse_screen("1280x800"), Ok(Mode::new(1280, 800)));
        for bad in [
            "",
            "640",
            "640x",
            "x400",
            "640X400",
            "640x400x2",
            "-1x400",
            "6 40x400",
            "a x b",
        ] {
            assert!(
                parse_screen(bad).unwrap_err().contains("WIDTHxHEIGHT"),
                "{bad:?}"
            );
        }
        // The bounds of the display service are named.
        assert!(parse_screen("1920x1080").unwrap_err().contains("over 1280"));
        assert!(parse_screen("1280x820").unwrap_err().contains("over 4 MiB"));
        assert!(parse_screen("32x400").unwrap_err().contains("under 64"));
        assert!(parse_screen("99999999999x400").is_err());
    }

    #[test]
    fn the_tables_of_the_default_mode_are_said_in_the_mode_of_the_run() {
        let line = "compositor: screen ready, 640x400, stride 2560";
        assert_eq!(at_mode(line, &Mode::DEFAULT), line);
        assert_eq!(
            at_mode(line, &Mode::new(1024, 768)),
            "compositor: screen ready, 1024x768, stride 4096"
        );
        assert_eq!(
            at_mode(
                "gpu-probe: screen 640x400, stride 2560, a cleared buffer",
                &Mode::new(480, 480)
            ),
            "gpu-probe: screen 480x480, stride 1920, a cleared buffer"
        );
        // A line that names neither is left alone.
        assert_eq!(
            at_mode("gpu: screen released", &Mode::new(1024, 768)),
            "gpu: screen released"
        );
    }

    #[test]
    fn a_job_that_asks_for_a_screen_has_it_on_its_thread_alone() {
        let large = Mode::new(1024, 768);
        let seen = with_screen(large, || {
            assert_eq!(
                gpu_args()[1],
                "virtio-gpu-device,bus=virtio-mmio-bus.23,xres=1024,yres=768"
            );
            assert_eq!(
                at_screen("screen 640x400, stride 2560"),
                "screen 1024x768, stride 4096"
            );
            // Another thread has the default mode all the while.
            std::thread::spawn(screen).join().unwrap()
        });
        assert_eq!(seen, Mode::DEFAULT);
        // And the thread has it back when the job ends, nested jobs included.
        assert_eq!(screen(), Mode::DEFAULT);
        with_screen(large, || {
            with_screen(Mode::new(480, 480), || {
                assert_eq!(screen(), Mode::new(480, 480))
            });
            assert_eq!(screen(), large);
        });
        assert_eq!(screen(), Mode::DEFAULT);
    }

    #[test]
    fn the_gpu_device_carries_the_mode_in_its_properties() {
        // The default run: the device the images always had.
        assert_eq!(
            gpu_args()[1],
            "virtio-gpu-device,bus=virtio-mmio-bus.23,xres=640,yres=400"
        );
    }
}

#[cfg(test)]
mod wake_tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::AtomicUsize;

    /// A monitor that counts its connects, and makes `flag` at the first one.
    fn monitor(name: &str) -> (PathBuf, PathBuf, Arc<AtomicUsize>) {
        let at = std::env::temp_dir().join(format!("stafeto-wt-{}-{name}", crate::unique_id()));
        let (socket, flag) = (at.with_extension("mon"), at.with_extension("flag"));
        let listener = UnixListener::bind(&socket).unwrap();
        let connects = Arc::new(AtomicUsize::new(0));
        let (counted, made) = (Arc::clone(&connects), flag.clone());
        std::thread::spawn(move || {
            for _ in listener.incoming() {
                counted.fetch_add(1, Ordering::SeqCst);
                let _ = std::fs::write(&made, b"");
            }
        });
        (socket, flag, connects)
    }

    fn watched(script: &str, flag: &Path, socket: PathBuf, count: &'static AtomicU32) -> Run {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", script, "sh"]).arg(flag);
        let watch = Watch::new(socket, Duration::from_millis(300), count);
        Run::spawn(cmd, Input::Null, Box::new(|_| {}), Some(watch)).unwrap()
    }

    /// A child that says its second line only after the connect.
    #[test]
    fn a_guest_that_goes_on_after_the_connect_is_counted() {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let (socket, flag, connects) = monitor("woken");
        let script = "echo one; while [ ! -e \"$1\" ]; do sleep 0.02; done; echo two";
        let mut run = watched(script, &flag, socket, &COUNT);
        run.expect("two", Duration::from_secs(20)).unwrap();
        run.stop();
        assert_eq!(connects.load(Ordering::SeqCst), 1);
        assert_eq!(COUNT.load(Ordering::SeqCst), 1);
        let _ = std::fs::remove_file(flag);
    }

    /// The trace of the timer stays for a run that a connect woke or that ended silent.
    #[test]
    fn the_timer_trace_stays_only_for_a_run_that_slept() {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir();
        let id = crate::unique_id();
        for (slept, silent) in [(false, false), (true, false), (false, true)] {
            let file = dir.join(format!("stafeto-trace-{id}-{slept}-{silent}.log"));
            std::fs::write(&file, "arm_gt_ctl_write").expect("the file");
            let mut cmd = Command::new("true");
            let socket = dir.join(format!("stafeto-trace-{id}.mon"));
            let mut watch = Watch::new(socket, WAKE_AFTER, &COUNT).traced(&mut cmd, file.clone());
            assert!(cmd.get_args().any(|a| a == "enable=arm_gt_*"));
            watch.woke = slept;
            watch.connected = silent.then(Instant::now);
            drop(watch);
            assert_eq!(file.exists(), slept || silent, "{slept} {silent}");
            let _ = std::fs::remove_file(file);
        }
    }

    /// A child that falls silent twice and goes on at each connect.
    #[test]
    fn a_guest_that_sleeps_twice_is_woken_twice() {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let (socket, flag, connects) = monitor("twice");
        let wait = "while [ ! -e \"$1\" ]; do sleep 0.02; done; rm \"$1\"";
        let script = format!("echo one; {wait}; echo two; {wait}; echo three");
        let mut run = watched(&script, &flag, socket, &COUNT);
        assert!(
            run.expect("three", Duration::from_secs(5)).is_ok(),
            "the second silence got no connect"
        );
        run.stop();
        assert!(connects.load(Ordering::SeqCst) >= 2);
        assert_eq!(COUNT.load(Ordering::SeqCst), 2);
        let _ = std::fs::remove_file(flag);
    }

    /// A child that says nothing after any connect fails the wait, after all the connects of a
    /// run, and is not counted.
    #[test]
    fn a_guest_that_stays_silent_fails() {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let (socket, flag, connects) = monitor("silent");
        let mut run = watched("echo one; exec sleep 30", &flag, socket, &COUNT);
        assert!(run.expect("two", Duration::from_secs(4)).is_err());
        run.stop();
        assert_eq!(connects.load(Ordering::SeqCst) as u32, WAKES);
        assert_eq!(
            COUNT.load(Ordering::SeqCst),
            0,
            "a silent guest was counted"
        );
        let _ = std::fs::remove_file(flag);
    }

    #[test]
    fn only_a_machine_with_an_sd_card_is_watched() {
        let mut cmd = Command::new("qemu-system-aarch64");
        cmd.args(["-device", "sdhci-pci,bus=pcie.0,addr=0x3"]);
        assert!(!Watch::wanted(&cmd));
        cmd.args(sd_card(Path::new("card.img")));
        assert!(Watch::wanted(&cmd));
    }
}
