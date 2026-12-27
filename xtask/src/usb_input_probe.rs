// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of the input service over USB (services/usb-input) on QEMU's two
//! `qemu-xhci` controllers, with `usb-kbd`, `usb-mouse`, `usb-hub` and a
//! `usb-storage` the service refuses. The guest probe (tests/usb-input-probe)
//! holds the focus and says each event; xtask presses keys and moves the mouse
//! through QMP, and plugs and unplugs devices through the monitor:
//! - both controllers come up with their interrupts, the keyboard and the
//!   mouse are made out, the disk is refused;
//! - keys, the movement and a button reach the focus; a burst the probe does
//!   not read leaves no key down;
//! - a keyboard unplugged releases its key; keyboards behind one and two hubs
//!   type; a hub unplugged releases the keys behind it; a device that leaves
//!   while it is made out harms nothing; 100 plugs take no slot for good; the
//!   seventh device under one root port is refused; a port that flaps is left
//!   alone and its neighbour types;
//! - the service ends twenty times with a key held: init stops both
//!   controllers, their memory stays as it is while the host goes on typing,
//!   and input comes back.
//!
//! A run without controllers leaves the service broken and the system alive. A
//! run under -icount judges the steps of the service. A last image has the
//! compositor and a client with a window (focus-probe, role `h`), which hears
//! the key it held released when the service ends.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::focus_probe::Qmp;
use crate::monitor::Monitor;
use crate::qemu::{Input, Run};
use crate::{
    BOOT_PROFILE, CHILD_STACK_SIZE, INIT_STACK_SIZE, ImageProgram, TERM_B, Variant, build,
    build_boot_image, comp_probe, longest_steps, qemu,
};

/// The service holds two controllers' tables (about 16 KiB) and builds them on its stack.
const SERVICE_STACK: u32 = 64 * 1024;
const PROBE_STACK: u32 = 32 * 1024;

/// The breaks an image may carry: of init's table or of the service.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Broken {
    Nothing,
    Init(&'static str),
    Service(&'static str),
}

/// The tag of the service's lines of steps.
const TAG: &str = "9";
/// The most one step of the service may take: 0.9 of term B.
const STEP_MAX: u64 = TERM_B * 9 / 10;
/// The kinds of the service's steps that must come: GRANT, READ and the
/// interrupt.
const STEP_KINDS: [(usize, &str); 3] = [(1, "Grant"), (3, "Read"), (65, "the interrupt")];

const WITHIN: Duration = Duration::from_secs(60);
/// Linux's codes of the keys the run presses, with QEMU's names.
const KEYS: [(&str, u16); 6] = [
    ("a", 30),
    ("b", 48),
    ("c", 46),
    ("d", 32),
    ("e", 18),
    ("z", 44),
];
const BTN_LEFT: u16 = 0x110;

fn code(key: &str) -> u16 {
    KEYS.iter().find(|k| k.0 == key).map_or(0, |k| k.1)
}

/// The scratch directory: the monitor, QMP and the disk of the stick.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Scratch, String> {
        let dir = std::env::temp_dir().join(format!("stafeto-usb-{}", crate::unique_id()));
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let stick = dir.join("stick.img");
        std::fs::write(&stick, vec![0; 1 << 20])
            .map_err(|e| format!("{}: {e}", stick.display()))?;
        Ok(Scratch(dir))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What the devices of the machine are.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Devices {
    /// A keyboard on the first controller, a mouse and a disk on the second.
    Usual,
    /// A keyboard on the first controller.
    Keyboard,
    /// No controller.
    None,
}

fn command(
    image: &Path,
    kernel: &Path,
    scratch: &Scratch,
    devices: Devices,
    gpu: bool,
) -> std::process::Command {
    let mut cmd = qemu::command(&qemu::VIRT, kernel, Some(image));
    cmd.args(["-display", "none", "-serial", "stdio"]);
    for (flag, name) in [("-monitor", "monitor.sock"), ("-qmp", "qmp.sock")] {
        cmd.arg(flag);
        cmd.arg(format!(
            "unix:{},server=on,wait=off",
            scratch.0.join(name).display()
        ));
    }
    if gpu {
        cmd.args(qemu::gpu_args());
    }
    let device = |cmd: &mut std::process::Command, what: &str| {
        cmd.args(["-device", what]);
    };
    if devices != Devices::None {
        device(&mut cmd, "qemu-xhci,id=c0,addr=04.0");
        device(&mut cmd, "qemu-xhci,id=c1,addr=06.0");
        device(&mut cmd, "usb-kbd,bus=c0.0,port=1,id=kbd");
    }
    if devices == Devices::Usual {
        device(&mut cmd, "usb-mouse,bus=c1.0,port=1,id=mouse");
        cmd.args(["-drive"]);
        cmd.arg(format!(
            "if=none,id=stick,format=raw,file={}",
            scratch.0.join("stick.img").display()
        ));
        // Behind a hub the disk is at full speed: by itself QEMU puts it on a
        // SuperSpeed port, which the service leaves alone.
        device(&mut cmd, "usb-hub,bus=c1.0,port=2,id=base");
        device(
            &mut cmd,
            "usb-storage,bus=c1.0,port=2.1,drive=stick,id=storage",
        );
    }
    cmd
}

/// A running machine: its lines one by one, its monitor and QMP.
struct Rig {
    run: Run,
    monitor: Monitor,
    qmp: Qmp,
    /// The keys and buttons down, by the events the probe read.
    down: BTreeSet<u16>,
    lost: u32,
}

impl Rig {
    fn start(cmd: std::process::Command, scratch: &Scratch) -> Result<Rig, String> {
        let run = Run::start(cmd, Input::Null)?;
        let sockets = Monitor::connect(&scratch.0.join("monitor.sock"), Duration::from_secs(20))
            .and_then(|monitor| {
                let qmp = Qmp::connect(&scratch.0.join("qmp.sock"), Duration::from_secs(20))?;
                Ok((monitor, qmp))
            });
        let (monitor, qmp) = match sockets {
            Ok(sockets) => sockets,
            Err(e) => {
                let lines = run.stop().lines;
                return Err(format!("{e}; the run said {lines:?}"));
            }
        };
        Ok(Rig {
            run,
            monitor,
            qmp,
            down: BTreeSet::new(),
            lost: 0,
        })
    }

    /// The next line, which the events are read from; an error on a line
    /// that says the service or the probe went wrong.
    fn line(&mut self, what: &str, end: Instant) -> Result<String, String> {
        if Instant::now() >= end {
            return Err(format!("{what} did not come in {WITHIN:?}"));
        }
        let line = self.run.expect_line(what, |_| true, WITHIN)?;
        self.note(&line, what)?;
        Ok(line)
    }

    /// What a line says about the events and the run.
    fn note(&mut self, line: &str, what: &str) -> Result<(), String> {
        if [
            "usb-input-probe: failed",
            "no interrupt, polling",
            "given up",
            "DMA memory written",
            "did not stop",
            "focus-probe: failed",
        ]
        .iter()
        .any(|bad| line.contains(bad))
        {
            return Err(format!("the run said {line:?} while waiting for {what}"));
        }
        if line.ends_with("usb-input-probe: lost") {
            self.lost += 1;
        }
        if line.ends_with("usb-input-probe: the service went") {
            // The owner of a session releases what it held when it closes.
            self.down.clear();
        }
        if let Some((_, event)) = line.split_once("usb-input-probe: ev ") {
            let mut words = event.split(' ').map(|w| w.parse::<i64>().unwrap_or(-1));
            if let (Some(1), Some(key), Some(value)) = (words.next(), words.next(), words.next()) {
                if value == 1 {
                    self.down.insert(key as u16);
                } else {
                    self.down.remove(&(key as u16));
                }
            }
        }
        Ok(())
    }

    /// Reads the lines of the next `time`, so that what was said before is
    /// behind.
    fn drain(&mut self, time: Duration) -> Result<(), String> {
        self.listen(time).map(drop)
    }

    /// The lines that come within `time`.
    fn listen(&mut self, time: Duration) -> Result<Vec<String>, String> {
        let end = Instant::now() + time;
        let mut seen = Vec::new();
        while Instant::now() < end {
            // Silence is no error here.
            if let Ok(line) = self
                .run
                .expect_line("any line", |_| true, Duration::from_millis(20))
            {
                self.note(&line, "the rest")?;
                seen.push(line);
            }
        }
        Ok(seen)
    }

    /// The lines up to one that holds `what`.
    fn until(&mut self, what: &str) -> Result<String, String> {
        let end = Instant::now() + WITHIN;
        loop {
            let line = self.line(what, end)?;
            if line.contains(what) {
                return Ok(line);
            }
        }
    }

    /// The lines until each of `wanted` came, in any order.
    fn all(&mut self, wanted: &[&str]) -> Result<(), String> {
        let mut left: Vec<&str> = wanted.to_vec();
        let end = Instant::now() + WITHIN;
        while !left.is_empty() {
            let line = self.line(&format!("{left:?}"), end)?;
            if let Some(at) = left.iter().position(|w| line.contains(w)) {
                left.remove(at);
            }
        }
        Ok(())
    }

    fn event(&mut self, kind: u16, code: u16, value: i32) -> Result<(), String> {
        let wanted = format!("usb-input-probe: ev {kind} {code} {value}");
        let end = Instant::now() + WITHIN;
        loop {
            let line = self.line(&wanted, end)?;
            if line.ends_with(&wanted) {
                return Ok(());
            }
        }
    }

    fn input(&mut self, events: &str) -> Result<(), String> {
        self.qmp
            .query(&format!(
                r#"{{"execute":"input-send-event","arguments":{{"events":[{events}]}}}}"#
            ))
            .map(drop)
    }

    fn key(&mut self, key: &str, down: bool) -> Result<(), String> {
        self.input(&format!(
            r#"{{"type":"key","data":{{"down":{down},"key":{{"type":"qcode","data":"{key}"}}}}}}"#
        ))
    }

    fn tap(&mut self, key: &str) -> Result<(), String> {
        self.key(key, true)?;
        self.key(key, false)
    }

    /// A press and a release that reach the focus.
    fn types(&mut self, key: &str) -> Result<(), String> {
        self.tap(key)?;
        self.event(1, code(key), 1)?;
        self.event(1, code(key), 0)
    }

    fn plug(&mut self, what: &str) -> Result<(), String> {
        self.monitor_command(&format!("device_add {what}"))
    }

    fn unplug(&mut self, id: &str) -> Result<(), String> {
        self.monitor_command(&format!("device_del {id}"))
    }

    fn monitor_command(&mut self, line: &str) -> Result<(), String> {
        let said = self.monitor.command(line, Duration::from_secs(10))?;
        if said.trim().is_empty() {
            Ok(())
        } else {
            Err(format!("{line}: {}", said.trim()))
        }
    }

    /// No key is down by the events read, after one more press.
    fn nothing_down(&mut self, after: &str) -> Result<(), String> {
        self.types("z")?;
        if self.down.is_empty() {
            Ok(())
        } else {
            Err(format!("keys stuck down {after}: {:?}", self.down))
        }
    }

    fn finish<T>(self, result: Result<T, String>) -> Result<(T, Vec<String>), String> {
        let outcome = self.run.stop();
        match result {
            Ok(value) => Ok((value, outcome.lines)),
            Err(e) => {
                let from = outcome.lines.len().saturating_sub(40);
                Err(format!("{e}\n{}", outcome.lines[from..].join("\n")))
            }
        }
    }
}

/// The start: both controllers and their devices, and the focus.
fn started(rig: &mut Rig) -> Result<(), String> {
    rig.all(&[
        "usb-input: controller 0 up",
        "usb-input: controller 1 up",
        " i0 keyboard",
        " i0 mouse",
        "no keyboard or mouse",
        "usb-input-probe: focus",
    ])
}

fn keys_and_mouse(rig: &mut Rig) -> Result<(), String> {
    rig.types("a")?;
    rig.input(
        r#"{"type":"rel","data":{"axis":"x","value":5}},{"type":"rel","data":{"axis":"y","value":-3}}"#,
    )?;
    rig.event(2, 0, 5)?;
    rig.event(2, 1, -3)?;
    for down in [true, false] {
        rig.input(&format!(
            r#"{{"type":"btn","data":{{"down":{down},"button":"left"}}}}"#
        ))?;
        rig.event(1, BTN_LEFT, i32::from(down))?;
    }
    Ok(())
}

/// Eighty presses that nobody reads fill the ring; what is down at the end
/// reaches the focus, and no key stays down.
fn burst(rig: &mut Rig) -> Result<(), String> {
    rig.tap("f11")?;
    rig.until("usb-input-probe: pausing")?;
    for n in 0..80 {
        let key = ["a", "b", "c", "d"][n % 4];
        rig.key(key, true)?;
        std::thread::sleep(Duration::from_millis(12));
        rig.key(key, false)?;
        std::thread::sleep(Duration::from_millis(12));
    }
    // The probe reads again; a press into a full ring would be lost too.
    std::thread::sleep(Duration::from_secs(4));
    rig.nothing_down("after a burst")?;
    if rig.lost == 0 {
        return Err("a burst past the ring was not said lost".to_owned());
    }
    Ok(())
}

/// Plug, unplug and hubs.
fn hot_plug(rig: &mut Rig) -> Result<(), String> {
    rig.key("a", true)?;
    rig.event(1, code("a"), 1)?;
    rig.unplug("kbd")?;
    rig.event(1, code("a"), 0)?;
    rig.plug("usb-kbd,bus=c0.0,port=1,id=kbd")?;
    rig.until(" i0 keyboard")?;
    rig.types("b")?;
    rig.unplug("kbd")?;
    rig.until(" gone")?;
    // One hub, then two.
    rig.plug("usb-hub,bus=c0.0,port=2,id=hub1")?;
    rig.plug("usb-kbd,bus=c0.0,port=2.1,id=kbd1")?;
    rig.until(" i0 keyboard")?;
    rig.types("c")?;
    rig.unplug("kbd1")?;
    rig.until(" gone")?;
    rig.plug("usb-hub,bus=c0.0,port=2.2,id=hub2")?;
    rig.plug("usb-kbd,bus=c0.0,port=2.2.1,id=kbd2")?;
    rig.until(" i0 keyboard")?;
    rig.types("d")?;
    // The hubs go with a key held behind them.
    rig.key("e", true)?;
    rig.event(1, code("e"), 1)?;
    rig.unplug("hub1")?;
    rig.event(1, code("e"), 0)?;
    // A device that leaves while it is made out.
    for n in 0..5 {
        rig.plug(&format!("usb-kbd,bus=c0.0,port=3,id=quick{n}"))?;
        std::thread::sleep(Duration::from_millis(40 * n));
        rig.unplug(&format!("quick{n}"))?;
        std::thread::sleep(Duration::from_millis(300));
    }
    // Those that stayed long enough were made out: their lines go first.
    rig.drain(Duration::from_secs(2))?;
    rig.plug("usb-kbd,bus=c0.0,port=1,id=kbd")?;
    rig.until(" i0 keyboard")?;
    rig.types("a")?;
    rig.nothing_down("after hubs and unplugs")
}

/// The plugs of one run of slots.
const PLUGS: usize = 100;

/// A hundred plugs, spread over ports so that none connects five times in ten
/// seconds: each is made out, so no slot is taken for good.
fn plugs(rig: &mut Rig) -> Result<(), String> {
    rig.plug("usb-hub,bus=c1.0,port=3,id=farm")?;
    std::thread::sleep(Duration::from_millis(500));
    let places = ["4", "3.1", "3.2", "3.3", "3.4", "3.5", "3.6", "3.7", "3.8"];
    for n in 0..PLUGS {
        // A port at the hub's row is used once in nine plugs.
        let port = places[n % places.len()];
        rig.plug(&format!("usb-mouse,bus=c1.0,port={port},id=m{n}"))?;
        rig.until(" i0 mouse")
            .map_err(|e| format!("plug {n} at port {port}: {e}"))?;
        rig.unplug(&format!("m{n}"))?;
        rig.until(" gone")
            .map_err(|e| format!("unplug {n} at port {port}: {e}"))?;
    }
    rig.unplug("farm")?;
    std::thread::sleep(Duration::from_millis(500));
    Ok(())
}

/// The seventh device under one root port finds no room.
fn share(rig: &mut Rig) -> Result<(), String> {
    rig.plug("usb-hub,bus=c0.0,port=4,id=wide")?;
    for n in 1..=5 {
        rig.plug(&format!("usb-mouse,bus=c0.0,port=4.{n},id=s{n}"))?;
        rig.until(" i0 mouse")?;
    }
    rig.plug("usb-mouse,bus=c0.0,port=4.6,id=s6")?;
    rig.until("no room")?;
    rig.types("b")?;
    rig.unplug("wide")?;
    std::thread::sleep(Duration::from_secs(1));
    Ok(())
}

/// A port that connects again and again is left alone, its neighbour types.
fn flap(rig: &mut Rig) -> Result<(), String> {
    for n in 0..8 {
        rig.plug(&format!("usb-mouse,bus=c0.0,port=4,id=f{n}"))?;
        std::thread::sleep(Duration::from_millis(250));
        rig.unplug(&format!("f{n}"))?;
        std::thread::sleep(Duration::from_millis(100));
    }
    rig.until("connects too often")?;
    rig.types("c")
}

/// The ends of the service: init marks a service broken at the fifth failure
/// within 60 s, so each boot takes fewer.
const KILLS_A_BOOT: usize = 4;
const BOOTS: usize = 5;
pub const KILLS: usize = KILLS_A_BOOT * BOOTS;

/// The service ends with a key held. While init watches the memory of the
/// stopped controllers, the host goes on typing and moving.
fn kill(rig: &mut Rig) -> Result<(), String> {
    rig.key("a", true)?;
    rig.event(1, code("a"), 1)?;
    rig.input(r#"{"type":"key","data":{"down":true,"key":{"type":"qcode","data":"f12"}}},{"type":"key","data":{"down":false,"key":{"type":"qcode","data":"f12"}}}"#)?;
    rig.until("usb-input: crashing on F12")?;
    // The dead instance left one transfer at the mouse and none at the
    // keyboard: the first move completes it, and a controller that still
    // runs writes the report. The moves go in after init read the object the
    // first time, and the end of the watch must not have come when they are in.
    // Init watches only a device its stop held.
    rig.until("init: input watches its DMA memory")?;
    for _ in 0..3 {
        rig.input(r#"{"type":"rel","data":{"axis":"x","value":1}}"#)?;
        std::thread::sleep(Duration::from_millis(20));
    }
    let seen = rig.listen(Duration::from_millis(100))?;
    if seen.iter().any(|l| l.contains("DMA memory")) {
        return Err("the watch of init ended before the input was in".into());
    }
    let left: Vec<&str> = [
        "init: input DMA memory unchanged",
        "usb-input-probe: the service went",
    ]
    .into_iter()
    .filter(|w| !seen.iter().any(|l| l.contains(w)))
    .collect();
    rig.all(&left)?;
    rig.key("a", false)?;
    rig.all(&["usb-input-probe: focus", " i0 keyboard", " i0 mouse"])?;
    // The keys the dead instance's devices queued are gone with the reset.
    rig.types("d")?;
    rig.nothing_down("after a kill")
}

/// An image of the probe: the features of init and of the service.
macro_rules! image {
    ($init:expr, $service:expr) => {
        [
            ("init", "init", INIT_STACK_SIZE, $init),
            ("usb-input", "usb-input", SERVICE_STACK, $service),
            ("usb-input-probe", "usb-input-probe", PROBE_STACK, &[]),
        ]
    };
}

const PROGRAMS: [ImageProgram; 3] = image!(&["table-usb-input", "dma-watch-long"], &["crash"]);
/// The image of the run under -icount: the service counts its steps.
const STEPS_PROGRAMS: [ImageProgram; 3] = image!(&["table-usb-input"], &["steps"]);
const NO_STOP: [ImageProgram; 3] = image!(
    &["table-usb-input", "dma-watch-long", "break-usb-no-stop"],
    &["crash"]
);
const SECOND_NOT_STOPPED: [ImageProgram; 3] = image!(
    &[
        "table-usb-input",
        "dma-watch-long",
        "break-usb-second-not-stopped"
    ],
    &["crash"]
);
const IRQ_NOT_ACKED: [ImageProgram; 3] = image!(
    &["table-usb-input", "dma-watch-long"],
    &["crash", "break-usb-irq-not-acked"]
);
const NO_TIMER: [ImageProgram; 3] = image!(
    &["table-usb-input", "dma-watch-long"],
    &["crash", "break-usb-no-timer"]
);
/// The image of the row of a controller the table does not fit.
const MISFIT: [ImageProgram; 3] = image!(&["table-usb-input", "usb-wrong-caplength"], &[]);
/// The image of the compositor's row.
const COMPOSITOR_PROGRAMS: [ImageProgram; 5] = [
    ("init", "init", INIT_STACK_SIZE, &["table-usb-compositor"]),
    (
        "virtio-gpu",
        "virtio-gpu",
        crate::gpu_probe::GPU_STACK_SIZE,
        &[],
    ),
    ("usb-input", "usb-input", SERVICE_STACK, &["crash"]),
    ("compositor", "compositor", comp_probe::COMP_STACK_SIZE, &[]),
    ("focus-probe", "focus-probe", CHILD_STACK_SIZE, &[]),
];

fn image(name: &'static str, broken: Broken, quick: bool) -> Result<PathBuf, String> {
    let programs: &'static [ImageProgram] = match broken {
        Broken::Nothing if quick => &STEPS_PROGRAMS,
        Broken::Nothing => &PROGRAMS,
        Broken::Init("break-usb-no-stop") => &NO_STOP,
        Broken::Init(_) => &SECOND_NOT_STOPPED,
        Broken::Service("break-usb-irq-not-acked") => &IRQ_NOT_ACKED,
        Broken::Service(_) => &NO_TIMER,
    };
    build_boot_image(name, programs, BOOT_PROFILE)
}

/// The first boot, with every scenario, then [`KILLS_A_BOOT`] ends of the
/// service; how long the first key took from the start of QEMU.
fn main_run(kernel: &Path) -> Result<Duration, String> {
    let image = image("boot-usb-input.img", Broken::Nothing, false)?;
    let mut first = Duration::ZERO;
    for boot in 0..BOOTS {
        let scratch = Scratch::new()?;
        let began = Instant::now();
        let mut rig = Rig::start(
            command(&image, kernel, &scratch, Devices::Usual, false),
            &scratch,
        )?;
        let result = (|| {
            started(&mut rig)?;
            rig.types("a")?;
            if boot == 0 {
                first = began.elapsed();
                keys_and_mouse(&mut rig)?;
                burst(&mut rig)?;
                hot_plug(&mut rig)?;
                plugs(&mut rig)?;
                share(&mut rig)?;
                flap(&mut rig)?;
            }
            for n in 0..KILLS_A_BOOT {
                kill(&mut rig).map_err(|e| format!("kill {n}: {e}"))?;
            }
            Ok(())
        })();
        rig.finish(result)
            .map_err(|e| format!("boot {boot}: {e}"))?;
    }
    Ok(first)
}

/// Short rows for the breaks: each must fail the one that names it.
fn short_run(kernel: &Path, broken: Broken) -> Result<(), String> {
    let image = image("boot-usb-input-break.img", broken, false)?;
    let scratch = Scratch::new()?;
    let mut rig = Rig::start(
        command(&image, kernel, &scratch, Devices::Usual, false),
        &scratch,
    )?;
    let result = (|| {
        started(&mut rig)?;
        keys_and_mouse(&mut rig)?;
        rig.key("a", true)?;
        rig.event(1, code("a"), 1)?;
        rig.unplug("kbd")?;
        rig.event(1, code("a"), 0)?;
        rig.plug("usb-kbd,bus=c0.0,port=1,id=kbd")?;
        rig.until(" i0 keyboard")?;
        kill(&mut rig)
    })();
    rig.finish(result).map(drop)
}

/// A machine with no controller: the service is broken for good, the system
/// goes on.
/// Init's line when no load of the service succeeds: without the controllers
/// the BARs it places do not settle.
const NO_INPUT: &str = "init: input did not load: BadState; broken";

fn absent(kernel: &Path) -> Result<(), String> {
    let image = image("boot-usb-input-absent.img", Broken::Nothing, false)?;
    let scratch = Scratch::new()?;
    let mut rig = Rig::start(
        command(&image, kernel, &scratch, Devices::None, false),
        &scratch,
    )?;
    let result = (|| {
        rig.until(NO_INPUT)?;
        rig.until("usb-input-probe: failed: no service gave the focus")
            .map(drop)
    })();
    // The probe's line is the proof that the system runs: it is no failure here.
    ends_with_lines(rig, result, &[NO_INPUT, "no service gave the focus"])
}

/// Controllers whose `CAPLENGTH` is not the table's: the service ends with
/// code 8 before it writes to one, twice, and the system goes on without input.
fn misfit(kernel: &Path) -> Result<(), String> {
    let image = build_boot_image("boot-usb-input-caplength.img", &MISFIT, BOOT_PROFILE)?;
    let scratch = Scratch::new()?;
    let mut rig = Rig::start(
        command(&image, kernel, &scratch, Devices::Usual, false),
        &scratch,
    )?;
    let wanted = [
        "no controller this image stops: CAPLENGTH 0x40, 0x20 expected",
        "init: input ended: exit code 8",
        "exit code 8 2 times in a row, marked broken",
        "no service gave the focus",
    ];
    let result = (|| {
        for line in wanted {
            rig.until(line)?;
        }
        Ok(())
    })();
    ends_with_lines(rig, result, &wanted)
}

/// A run in which the probe of the focus fails as it must: what counts is
/// that every line of `wanted` came.
fn ends_with_lines(rig: Rig, result: Result<(), String>, wanted: &[&str]) -> Result<(), String> {
    let outcome = rig.run.stop();
    match wanted
        .iter()
        .find(|w| !outcome.lines.iter().any(|l| l.contains(*w)))
    {
        Some(missing) => Err(match result {
            Err(e) => e,
            Ok(()) => format!("no line {missing:?}"),
        }),
        None => Ok(()),
    }
}

/// The steps of the service under -icount: its longest rows stay under
/// STEP_MAX.
fn steps(kernel: &Path) -> Result<Vec<(usize, u64, u64)>, String> {
    let image = image("boot-usb-input-steps.img", Broken::Nothing, true)?;
    let scratch = Scratch::new()?;
    let mut cmd = command(&image, kernel, &scratch, Devices::Usual, false);
    cmd.args(qemu::ICOUNT);
    let mut rig = Rig::start(cmd, &scratch)?;
    let result = (|| {
        started(&mut rig)?;
        keys_and_mouse(&mut rig)?;
        for _ in 0..3 {
            for key in ["a", "b", "c", "d", "e"] {
                rig.key(key, true)?;
            }
            for key in ["a", "b", "c", "d", "e"] {
                rig.key(key, false)?;
            }
            rig.event(1, code("e"), 0)?;
        }
        rig.unplug("mouse")?;
        rig.until(" gone")?;
        rig.plug("usb-mouse,bus=c1.0,port=1,id=mouse")?;
        rig.until(" i0 mouse")?;
        std::thread::sleep(Duration::from_secs(2));
        rig.nothing_down("under -icount")
    })();
    let (_, lines) = rig.finish(result)?;
    let rows = longest_steps(&lines, TAG);
    crate::step_line::within_b(&lines, TAG, crate::step_line::Kinds::All)?;
    for (kind, name) in STEP_KINDS {
        if !rows.iter().any(|(k, ..)| *k == kind) {
            return Err(format!("the service: no step {name}: {rows:?}"));
        }
    }
    if let Some(row) = rows.iter().find(|r| r.1 > STEP_MAX) {
        return Err(format!(
            "the service: a step past 0.9 of term B ({STEP_MAX}): {row:?}"
        ));
    }
    crate::check_waits(&lines, &[TAG], "usb-input-probe")?;
    Ok(rows)
}

/// The compositor releases the key of a client when the service ends.
fn compositor(kernel: &Path) -> Result<(), String> {
    let image = build_boot_image(
        "boot-usb-compositor.img",
        &COMPOSITOR_PROGRAMS,
        BOOT_PROFILE,
    )?;
    let scratch = Scratch::new()?;
    let mut rig = Rig::start(
        command(&image, kernel, &scratch, Devices::Keyboard, true),
        &scratch,
    )?;
    let result = (|| {
        rig.all(&["focus-probe: h holds the focus", " i0 keyboard"])?;
        // The compositor takes the keys of the service once it has its focus.
        std::thread::sleep(Duration::from_secs(2));
        rig.key("a", true)?;
        rig.until("focus-probe: h key down")?;
        rig.input(r#"{"type":"key","data":{"down":true,"key":{"type":"qcode","data":"f12"}}},{"type":"key","data":{"down":false,"key":{"type":"qcode","data":"f12"}}}"#)?;
        rig.until("usb-input: crashing on F12")?;
        rig.until("focus-probe: h key up")
            .map_err(|e| format!("the key of an ended service stayed down: {e}"))?;
        rig.until("focus-probe: ok").map(drop)
    })();
    rig.finish(result).map(drop)
}

/// `cargo xtask usb-input-probe`.
pub fn probe() -> Result<(), String> {
    let kernel = build(Variant::KeepPieces)?;
    let first = main_run(&kernel.image)?;
    absent(&kernel.image).map_err(|e| format!("usb-input-probe without controllers: {e}"))?;
    misfit(&kernel.image).map_err(|e| format!("usb-input-probe with another CAPLENGTH: {e}"))?;
    compositor(&kernel.image).map_err(|e| format!("usb-input-probe with the compositor: {e}"))?;
    let rows = steps(&kernel.image).map_err(|e| format!("usb-input-probe under -icount: {e}"))?;
    println!(
        "usb-input-probe: keys and mouse through two controllers, {PLUGS} plugs, hubs, {KILLS} ends of the service with the memory unchanged; first key {:.1} s after the start of QEMU; steps {rows:?}",
        first.as_secs_f32()
    );
    Ok(())
}

/// A break of the image and the words the probe must say about it.
const BREAKS: [(Broken, &str); 4] = [
    (Broken::Init("break-usb-no-stop"), "DMA memory written"),
    (
        Broken::Init("break-usb-second-not-stopped"),
        "DMA memory written",
    ),
    (
        Broken::Service("break-usb-irq-not-acked"),
        "no interrupt, polling",
    ),
    (
        Broken::Service("break-usb-no-timer"),
        "usb-input: controller 0 up",
    ),
];

/// `cargo xtask usb-input-breaks`: each break fails the probe with its words.
pub fn breaks() -> Result<(), String> {
    let kernel = build(Variant::KeepPieces)?;
    for (broken, words) in BREAKS {
        let (Broken::Init(name) | Broken::Service(name)) = broken else {
            continue;
        };
        match short_run(&kernel.image, broken) {
            Ok(()) => return Err(format!("usb-input-breaks: {name}: the probe passed")),
            Err(e) if e.lines().next().is_some_and(|l| l.contains(words)) => {
                println!("usb-input-breaks: {name}: caught: {words}")
            }
            Err(e) => return Err(format!("usb-input-breaks: {name}: {words:?} expected: {e}")),
        }
    }
    Ok(())
}
