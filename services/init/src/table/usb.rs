// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The input service over USB (services/usb-input) on QEMU's `virt` with two
//! `qemu-xhci` controllers, and the images of its probe (`cargo xtask
//! usb-input-probe`). No image that ships has it.
//!
//! The service takes the name `input`, so the display service and the
//! compositor use it as they use the Virtio driver. It holds one DMA object,
//! `dma` (64 pages, uncached: 32 a controller), the window `usb` over both
//! controllers' registers and a line a controller. Init places the BARs and
//! the command words before each load. When an instance ended, init clears
//! `USBCMD` of each controller and waits for `HCHalted`, then clears each
//! command word; every step is in `release`, so that a controller that does
//! not answer leaves the other stopped, and its memory stays with init.
//!
//! The service writes nothing to a controller whose `CAPLENGTH` differs from
//! the table's. Init's stop does not compare it: it writes `USBCMD` at the
//! table's offset, and a controller that does not confirm there keeps the
//! memory with init after the first end.

use super::{
    At, Binding, Budget, Confirm, Dma, Gate, Kind, Record, Restart, Window, Write, comp, ramfs,
};
use crate::PAGE;
use crate::watch::Watch;
use virtio_pci::qemu;

const MS: u64 = 1_000_000;
/// The length of `CAPLENGTH` of QEMU's `qemu-xhci`, where `USBCMD` is; the
/// service compares and ends without touching a controller that differs.
pub const CAPLENGTH: u64 = 0x40;
const USBCMD: u64 = CAPLENGTH;
const USBSTS: u64 = CAPLENGTH + 4;
const RUN: u32 = 1;
const HALTED: u32 = 1;
/// The part of the window of one controller.
const PART: u64 = qemu::USB_BAR_LEN;
/// The window `ecam`, from the first function to the end of the second's page.
const ECAM_LEN: u64 = qemu::USB_FUNCTIONS[1] + PAGE - qemu::USB_FUNCTIONS[0];
const fn config(controller: usize) -> u64 {
    qemu::USB_FUNCTIONS[controller] - qemu::USB_FUNCTIONS[0]
}
/// The command register of a function.
const COMMAND: u64 = pci::COMMAND as u64;
const COMMAND_WORD: u32 = pci::MEMORY | pci::BUS_MASTER;

const fn place(offset: u64, value: u32, settled: u32) -> Write {
    Write {
        window: "ecam",
        offset,
        bits: 32,
        value,
        settled,
        only_if: None,
        confirm: None,
    }
}

const fn bar(controller: usize) -> u64 {
    qemu::USB_BAR + controller as u64 * PART
}

/// Before each load: the 64-bit BAR 0 and the command word of each function.
static START: [Write; 6] = [
    place(config(0) + 0x10, bar(0) as u32, 0xFFFF_C000),
    place(config(0) + 0x14, 0, 0xFFFF_FFFF),
    place(config(0) + COMMAND, COMMAND_WORD, COMMAND_WORD),
    place(config(1) + 0x10, bar(1) as u32, 0xFFFF_C000),
    place(config(1) + 0x14, 0, 0xFFFF_FFFF),
    place(config(1) + COMMAND, COMMAND_WORD, COMMAND_WORD),
];

/// `USBCMD` = 0 and `HCHalted` of one controller, while its registers decode.
const fn halt(controller: usize) -> Write {
    let at = controller as u64 * PART;
    Write {
        window: "usb",
        offset: at + USBCMD,
        bits: 32,
        value: 0,
        settled: RUN,
        only_if: Some(Gate {
            window: "ecam",
            offset: config(controller) + COMMAND,
            bits: pci::MEMORY,
            stands: &[],
        }),
        confirm: Some(Confirm {
            window: "usb",
            offset: at + USBSTS,
            mask: HALTED,
            value: HALTED,
            named: false,
            csts: false,
        }),
    }
}

/// Bus mastering and decoding off.
const fn off(controller: usize) -> Write {
    place(config(controller) + COMMAND, 0, 0xFFFF)
}

#[cfg(not(any(
    feature = "break-usb-no-stop",
    feature = "break-usb-second-not-stopped"
)))]
static RELEASE: [Write; 4] = [halt(0), halt(1), off(0), off(1)];
#[cfg(feature = "break-usb-no-stop")]
static RELEASE: [Write; 0] = [];
#[cfg(all(
    feature = "break-usb-second-not-stopped",
    not(feature = "break-usb-no-stop")
))]
static RELEASE: [Write; 2] = [halt(0), off(0)];

/// The object of an instance: 32 pages a controller.
pub const DMA: &[Dma] = &[Dma {
    name: "dma",
    size: 64 * PAGE,
    uncached: true,
    duplicate: false,
}];

/// The count of controllers, `CAPLENGTH` and the offset of each one's
/// registers, as `usb_input::Plan` reads them.
const ARGS: &[u8] = &{
    // `usb-wrong-caplength`: the probe's row of a controller the table does
    // not fit; the service ends on it and init's stop still holds.
    let expected = if cfg!(feature = "usb-wrong-caplength") {
        0x20
    } else {
        CAPLENGTH as u32
    };
    let words = [2u32, expected, 0, PART as u32];
    let mut bytes = [0; 16];
    let mut i = 0;
    while i < 16 {
        bytes[i] = words[i / 4].to_le_bytes()[i % 4];
        i += 1;
    }
    bytes
};

const BUDGETS: &[Budget] = &[Budget::of("serve", levels::USB_INPUT.budget())];

/// The input service over USB.
pub const USB_INPUT: Record = Record {
    name: "input",
    program: "usb-input",
    kind: Kind::Service(Watch {
        period_ns: 250 * MS,
        deadline_ns: 1000 * MS,
    }),
    priority: levels::USB_INPUT.level,
    ceiling: levels::USB_INPUT.ceiling,
    quota: 128 * PAGE,
    handle_limit: 64,
    windows: &[
        Window {
            name: "usb",
            base: qemu::USB_BAR,
            len: 2 * PART,
            duplicate: false,
            write_combine: false,
            at: At::Fixed,
        },
        Window {
            name: "ecam",
            base: qemu::USB_FUNCTIONS[0],
            len: ECAM_LEN,
            duplicate: false,
            write_combine: false,
            at: At::Fixed,
        },
    ],
    bindings: &[
        Binding {
            name: "irq0",
            line: qemu::USB_LINES[0],
            edge: false,
            of: None,
        },
        Binding {
            name: "irq1",
            line: qemu::USB_LINES[1],
            edge: false,
            of: None,
        },
    ],
    args: ARGS,
    dma: DMA,
    quiesce: &[],
    start: &START,
    release: &RELEASE,
    budgets: BUDGETS,
    free: ramfs::SERVICE_FREE,
    // No controller, or one the table does not stop: two such ends mark the
    // service broken and the system goes on without input.
    broken_after: Some((8, 2, 2 * crate::restart::WINDOW_NS)),
    ..super::input::INPUT
};

/// The probe (role `r`): holds the focus of the input service and says each
/// event it reads.
const PROBE: Record = Record {
    name: "usb-input-probe",
    program: "usb-input-probe",
    kind: Kind::Client,
    priority: 30,
    ceiling: 30,
    quota: 64 * PAGE,
    handle_limit: 32,
    restart: Restart::Never,
    console: true,
    connects: &["input"],
    args: b"r",
    ..comp::PROBE
};

/// The image of the probe of the service.
pub const TABLE: &[Record] = &[USB_INPUT, PROBE];

/// The compositor with the keyboard of the USB service.
const COMPOSITOR: Record = Record {
    connects: &["display", "input"],
    ..comp::PROBE_COMPOSITOR
};

/// A client with a window (focus-probe, role `h`): it has the focus, holds a
/// key and must hear it released when the input service ends.
const HOLDER: Record = Record {
    name: "usb-holder",
    program: "focus-probe",
    args: b"h",
    ..comp::PROBE
};

/// The image in which the compositor releases the keys of a service that ended.
pub const COMPOSITOR_TABLE: &[Record] = &[comp::DISPLAY, USB_INPUT, COMPOSITOR, HOLDER];

#[cfg(all(
    test,
    not(any(
        feature = "break-usb-no-stop",
        feature = "break-usb-second-not-stopped"
    ))
))]
mod tests {
    use super::*;

    /// Two controllers behind the windows of the record.
    struct Model {
        command: [u32; 2],
        usbcmd: [u32; 2],
        /// Whether the controller halts when its `RUN` is cleared.
        halts: [bool; 2],
    }

    impl Model {
        fn running() -> Model {
            Model {
                command: [COMMAND_WORD; 2],
                usbcmd: [RUN; 2],
                halts: [true; 2],
            }
        }
    }

    impl crate::device::Regs for Model {
        fn write(&mut self, _: &Record, q: &Write) -> bool {
            for c in 0..2 {
                if q.window == "ecam" && q.offset == config(c) + COMMAND {
                    self.command[c] = q.value;
                    return true;
                }
                if q.window == "usb" && q.offset == c as u64 * PART + USBCMD {
                    self.usbcmd[c] = q.value;
                    return true;
                }
            }
            false
        }

        fn confirmed(&mut self, _: &Record, at: Confirm) -> bool {
            let c = usize::from(at.offset >= PART);
            self.usbcmd[c] & RUN == 0 && self.halts[c]
        }

        fn gate_open(&mut self, _: &Record, g: Gate) -> bool {
            let c = usize::from(g.offset >= config(1));
            self.command[c] & g.bits != 0
        }
    }

    #[test]
    fn a_stop_halts_both_controllers_and_takes_their_bus_mastering() {
        let mut model = Model::running();
        assert!(crate::device::stop(&USB_INPUT, &mut model));
        assert_eq!(model.usbcmd, [0, 0]);
        assert_eq!(model.command, [0, 0]);
    }

    #[test]
    fn a_controller_that_does_not_halt_leaves_the_other_stopped() {
        let mut model = Model::running();
        model.halts[0] = false;
        // Not confirmed: init keeps the DMA object.
        assert!(!crate::device::stop(&USB_INPUT, &mut model));
        assert_eq!(model.usbcmd, [0, 0]);
        assert_eq!(model.command, [0, 0]);
    }
}
