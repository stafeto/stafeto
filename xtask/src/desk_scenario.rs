// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The scenario of `cargo xtask desk-probe`: what a person does at the desk, step by step, and
//! the list of windows and the screen each step must make.
//!
//! The probe holds a model of the desk (`Desk`): the clients from the lowest, where each is and
//! whether it is shown, which has the focus, the order of the panel's cells, and the order the
//! windows had the focus in. Each action of the person is made on QEMU's tablet and keyboard and
//! on the model; the model then writes the list the manager must print (`desk: state ...`),
//! the line of its panel (`desk: panel ...`), and, with the reference program of the desk
//! (`tools/desk-ref`, the same drawing code on the host), the CRC-32 the screen must have. The
//! run waits for the list, and then for a `screendump` of QEMU with that CRC (the frames and the
//! panel take a few periods of the compositor to reach the screen, so it asks again until the
//! time is up).
//!
//! The geometry of the clients and the launch list of the image (`/etc/desk.conf`) are the
//! constants below; a test holds the two together.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::focus_probe::Qmp;
use crate::gpu_probe::Scratch;
use crate::monitor::Monitor;
use crate::qemu::Run;

/// The size of a frame's border and bar, and of the panel and its parts (the policy's, in
/// ports/desk/policy.h).
pub const BORDER: u32 = 4;
pub const BAR: u32 = 24;
const PANEL_H: u32 = 24;
const LAUNCH_W: u32 = 64;
const CLOCK_W: u32 = 72;
const CELL_MAX: u32 = 160;

/// The size of the screen the tablet's axes are scaled to.
pub const SCREEN: (u32, u32) = (640, 400);

/// What the clock of the panel shows with `--fixed-clock`.
const CLOCK: &str = "12:00";

/// A window of a client: its place and size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

/// A client of the probe: its name (the title and the kind of the program), its window, its
/// colour (`desk-client`'s sixth argument) and whether the manager frames it.
#[derive(Clone, Copy, Debug)]
pub struct Client {
    pub name: &'static str,
    pub g: Geometry,
    pub colour: &'static str,
    pub framed: bool,
    /// Whether the client's window has buffers for the whole screen (the argument `resizable`);
    /// the launch list is written from it (a test holds the two together).
    #[cfg_attr(not(test), allow(dead_code))]
    pub resizable: bool,
}

const fn client(
    name: &'static str,
    (x, y, w, h): (u32, u32, u32, u32),
    colour: &'static str,
    framed: bool,
    resizable: bool,
) -> Client {
    Client {
        name,
        g: Geometry { x, y, w, h },
        colour,
        framed,
        resizable,
    }
}

/// The three clients the record's arguments start (table/desk.rs): alpha has buffers for the
/// whole screen and takes the size asked rounded down to a multiple of 8, gamma ignores a
/// request to close.
pub const ALPHA: Client = client("alpha", (60, 80, 200, 120), "C04040", true, true);
pub const BETA: Client = client("beta", (420, 60, 200, 110), "40A040", true, false);
pub const GAMMA: Client = client("gamma", (100, 230, 180, 100), "4040C0", true, false);

/// The programs of the launch list (`CONF`, the file `/etc/desk.conf` of the image), in the
/// order of its lines: four with a frame (the first, `delta`, with buffers for the whole screen,
/// so that a person can resize it by hand), and a dock along the bottom of the screen that is too
/// wide for one.
pub const LAUNCHED: [Client; 5] = [
    client("delta", (200, 60, 160, 100), "40A0A0", true, true),
    client("epsilon", (250, 150, 160, 110), "A040A0", true, false),
    client("zeta", (330, 200, 170, 100), "A0A040", true, false),
    client("eta", (30, 290, 170, 70), "808080", true, false),
    client("dock", (0, 330, 640, 60), "303060", false, false),
];

/// The launch list of the image.
pub const CONF: &[u8] = b"# The launch list of the desk image: NAME PATH ARGUMENTS.\n\
# NAME is the application id the program gives its window.\n\
delta /bin/desk-client delta 200 60 160 100 40A0A0 resizable\n\
epsilon /bin/desk-client epsilon 250 150 160 110 A040A0\n\
zeta /bin/desk-client zeta 330 200 170 100 A0A040\n\
eta /bin/desk-client eta 30 290 170 70 808080\n\
dock /bin/desk-client dock 0 330 640 60 303060\n";

/// A client in the model: where it is now and whether it is shown.
#[derive(Clone, Debug)]
struct Placed {
    client: Client,
    g: Geometry,
    shown: bool,
}

/// The desk as the person sees it: the clients from the lowest (a frame lies directly below its
/// client, the panel above all), the panel's cells in the order the manager learned of the
/// windows, the order the windows had the focus in (the last had it last), and the window with
/// the focus.
#[derive(Clone, Debug, Default)]
pub struct Desk {
    stack: Vec<Placed>,
    cells: Vec<&'static str>,
    history: Vec<&'static str>,
    focus: Option<&'static str>,
    launch: Vec<&'static str>,
}

impl Desk {
    pub fn new() -> Desk {
        Desk {
            launch: LAUNCHED.iter().map(|c| c.name).collect(),
            ..Desk::default()
        }
    }

    fn at(&self, name: &str) -> usize {
        self.stack
            .iter()
            .position(|p| p.client.name == name)
            .unwrap_or_else(|| panic!("the model has no window {name}"))
    }

    /// A window is made: it has the focus and the top place.
    pub fn add(&mut self, c: Client) {
        self.stack.push(Placed {
            client: c,
            g: c.g,
            shown: true,
        });
        self.cells.push(c.name);
        self.focus(c.name);
    }

    /// The window has the focus and the top place.
    pub fn focus(&mut self, name: &'static str) {
        let at = self.at(name);
        let window = self.stack.remove(at);
        self.stack.push(window);
        self.history.retain(|n| *n != name);
        self.history.push(name);
        self.focus = Some(name);
    }

    /// The window the focus goes back to when the one that has it goes or is minimized: the one
    /// that had it last, among those that are shown.
    fn back(&self) -> Option<&'static str> {
        self.history
            .iter()
            .rev()
            .find(|n| self.stack[self.at(n)].shown)
            .copied()
    }

    /// A window ends.
    pub fn remove(&mut self, name: &str) {
        let at = self.at(name);
        self.stack.remove(at);
        self.cells.retain(|n| *n != name);
        self.history.retain(|n| *n != name);
        self.focus = None;
        if let Some(next) = self.back() {
            self.focus(next);
        }
    }

    pub fn minimize(&mut self, name: &str) {
        let at = self.at(name);
        self.stack[at].shown = false;
        self.focus = None;
        if let Some(next) = self.back() {
            self.focus(next);
        }
    }

    pub fn restore(&mut self, name: &'static str) {
        let at = self.at(name);
        self.stack[at].shown = true;
        self.focus(name);
    }

    pub fn place(&mut self, name: &str, g: Geometry) {
        let at = self.at(name);
        self.stack[at].g = g;
    }

    pub fn geometry(&self, name: &str) -> Geometry {
        self.stack[self.at(name)].g
    }

    /// Super and Tab (Super, Shift and Tab with `back`): the window after the one with the
    /// focus in the order of the cells, the minimized ones skipped.
    pub fn cycle(&mut self, back: bool) {
        let here = self
            .focus
            .and_then(|f| self.cells.iter().position(|n| *n == f))
            .expect("a window has the focus");
        let n = self.cells.len();
        for k in 1..=n {
            let at = if back {
                (here + n - k) % n
            } else {
                (here + k) % n
            };
            let name = self.cells[at];
            if self.stack[self.at(name)].shown {
                self.focus(name);
                return;
            }
        }
    }

    /// The manager ended and started again: it learns of the windows in the order of the list,
    /// shows each and gives it the focus, so the stack stays, every window is shown and the last
    /// has the focus; the panel's cells follow that order.
    pub fn restart(&mut self) {
        for p in &mut self.stack {
            p.shown = true;
        }
        self.cells = self.stack.iter().map(|p| p.client.name).collect();
        self.history = self.cells.clone();
        self.focus = self.cells.last().copied();
    }

    /// The entries of the list, from the lowest.
    fn entries(&self) -> Vec<String> {
        let mut entries = Vec::new();
        for p in &self.stack {
            let g = p.g;
            let flag = if p.shown { "s" } else { "" };
            if p.client.framed {
                entries.push(format!(
                    "frame({})@{},{}/{}x{}/{flag}",
                    p.client.name,
                    g.x - BORDER,
                    g.y - BAR,
                    g.w + 2 * BORDER,
                    g.h + BAR + BORDER
                ));
            }
            let focus = if self.focus == Some(p.client.name) {
                "f"
            } else {
                ""
            };
            entries.push(format!(
                "{}@{},{}/{}x{}/{flag}{focus}",
                p.client.name, g.x, g.y, g.w, g.h
            ));
        }
        entries.push(format!("panel@0,0/{}x{PANEL_H}/s", SCREEN.0));
        entries
    }

    /// The text of the manager's list line after `desk: state `.
    pub fn state(&self) -> String {
        self.entries().join("; ")
    }

    /// The text of the manager's panel line after `desk: panel `.
    pub fn panel(&self) -> String {
        let cells: Vec<String> = self
            .cells
            .iter()
            .map(|n| {
                let shown = self.stack[self.at(n)].shown;
                format!(
                    "{n}{}{}",
                    if self.focus == Some(n) { ":f" } else { "" },
                    if shown { "" } else { ":h" }
                )
            })
            .collect();
        format!(
            "clock={CLOCK} launch={} cells={}",
            self.launch.join(","),
            cells.join(",")
        )
    }

    /// The `--colour` arguments of the reference program: a colour for each client the model has.
    fn colours(&self) -> Vec<String> {
        self.stack
            .iter()
            .map(|p| format!("{}={}", p.client.name, p.client.colour))
            .collect()
    }
}

/// How long a step may take on the emulation of QEMU, and under -icount (which is slow).
pub const WITHIN: Duration = Duration::from_secs(60);
pub const WITHIN_ICOUNT: Duration = Duration::from_secs(240);
/// The pause between the parts of a click: the move, the button down, the button up.
const PAUSE: Duration = Duration::from_millis(300);
/// How long the screen may take to show what a step made.
const SCREEN_WITHIN: Duration = Duration::from_secs(60);

/// Moves the tablet to (x, y) and clicks the left button there.
fn click(qmp: &mut Qmp, x: u32, y: u32) -> Result<(), String> {
    qmp.move_to(x, y, SCREEN.0, SCREEN.1)?;
    std::thread::sleep(PAUSE);
    qmp.left_button(true)?;
    std::thread::sleep(PAUSE);
    qmp.left_button(false)
}

/// Presses the left button at `from`, moves to `to` in `steps` points one after the other with
/// no pause between them (the manager gets them in a burst, within a period of the compositor's
/// clock), and lets go. A drag of a title has one step.
fn drag(qmp: &mut Qmp, from: (u32, u32), to: (u32, u32), steps: u32) -> Result<(), String> {
    qmp.move_to(from.0, from.1, SCREEN.0, SCREEN.1)?;
    std::thread::sleep(PAUSE);
    qmp.left_button(true)?;
    std::thread::sleep(PAUSE);
    for k in 1..=steps {
        let x = from.0 as i64 + (to.0 as i64 - from.0 as i64) * k as i64 / steps as i64;
        let y = from.1 as i64 + (to.1 as i64 - from.1 as i64) * k as i64 / steps as i64;
        qmp.move_to(x as u32, y as u32, SCREEN.0, SCREEN.1)?;
    }
    std::thread::sleep(PAUSE);
    qmp.left_button(false)
}

/// The reference program of the desk (`tools/desk-ref`) and the font it draws with.
pub struct Reference {
    program: PathBuf,
    font: PathBuf,
}

impl Reference {
    /// Builds what is missing (`tools/build-lvgl.py --host`, a few seconds when all is built).
    pub fn prepare() -> Result<Reference, String> {
        let root = crate::root();
        crate::run_cmd(crate::build_script(root.join("tools/build-lvgl.py")).arg("--host"))?;
        let host = root.join("target/lvgl-host");
        Ok(Reference {
            program: host.join("desk-ref"),
            font: host.join("LiberationSans-Regular.ttf"),
        })
    }

    /// The CRC-32 the screen of `desk` must have, and the picture (written to `picture`).
    fn crc(&self, desk: &Desk, picture: &Path) -> Result<u32, String> {
        let mut cmd = std::process::Command::new(&self.program);
        cmd.args(["--state", &desk.state(), "--panel", &desk.panel()]);
        for colour in desk.colours() {
            cmd.args(["--colour", &colour]);
        }
        cmd.arg("--out").arg(picture).arg(&self.font);
        let out = cmd
            .output()
            .map_err(|e| format!("{}: {e}", self.program.display()))?;
        if !out.status.success() {
            return Err(format!(
                "desk-ref failed ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .find_map(|l| l.strip_prefix("desk-ref: crc "))
            .and_then(|crc| u32::from_str_radix(crc.trim(), 16).ok())
            .ok_or_else(|| format!("no CRC in the output of desk-ref: {:?}", out.stdout))
    }
}

/// What the scenario needs besides the run: the monitor and the tablet, and, when the screen is
/// judged, the scratch directory and the reference program.
pub struct Driver<'a> {
    pub monitor: &'a mut Monitor,
    pub qmp: &'a mut Qmp,
    pub screen: Option<(&'a Scratch, &'a Reference)>,
    /// How long a step may take.
    pub within: Duration,
}

/// What follows `prefix` in the last line of the run that has it. The console is one stream of
/// bytes shared by the programs, so a line may have another program's text before it (the
/// manager says its lines again every second against a line cut in the middle).
fn last_line<'a>(run: &'a Run, prefix: &str) -> Option<&'a str> {
    run.lines()
        .iter()
        .rev()
        .find_map(|l| l.rfind(prefix).map(|at| &l[at + prefix.len()..]))
}

/// The step ends with the list `desk` makes, and, when the screen is judged, with the screen
/// the reference draws for it and the panel line the model has. A line that is another list
/// (a stage on the way) is passed.
fn step(run: &mut Run, d: &mut Driver, what: &str, desk: &Desk) -> Result<(), String> {
    let want = format!("desk: state {}", desk.state());
    let line = run.expect_line(
        what,
        |l| l.ends_with(&want) || crate::desk::said_failure(l),
        d.within,
    )?;
    if !line.ends_with(&want) {
        return Err(format!("while waiting for {what}: the run said {line:?}"));
    }
    let Some((scratch, reference)) = d.screen else {
        return Ok(());
    };
    let picture = scratch.picture().with_file_name("reference.ppm");
    let crc = reference.crc(desk, &picture)?;
    let deadline = Instant::now() + SCREEN_WITHIN;
    loop {
        let shot = d.monitor.screendump(&scratch.picture())?;
        if (shot.width, shot.height) != (SCREEN.0 as usize, SCREEN.1 as usize) {
            return Err(format!(
                "{what}: the screenshot is {}x{}, 640x400 expected",
                shot.width, shot.height
            ));
        }
        let panel = last_line(run, "desk: panel ");
        let panel_ok = panel == Some(desk.panel().as_str());
        if shot.crc32() == crc && panel_ok {
            return Ok(());
        }
        if Instant::now() >= deadline {
            let keep = crate::target_dir().join("desk-probe-fail");
            let _ = std::fs::create_dir_all(&keep);
            let _ = std::fs::copy(scratch.picture(), keep.join("screen.ppm"));
            let _ = std::fs::copy(&picture, keep.join("reference.ppm"));
            return Err(format!(
                "{what}: after {} s the screen's CRC-32 is {:08X}, desk-ref's {crc:08X} for {} (panel {}; the manager's panel line is {panel:?}); the screens are in {}",
                SCREEN_WITHIN.as_secs(),
                shot.crc32(),
                desk.state(),
                desk.panel(),
                keep.display()
            ));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

const READY: &str = "desk: ready 640x400";
const QUIT: &str = "desk: quit";
const RESTARTED: &str = "init: desk ended: exit code 0; restarts in ";
pub const STARTED: &str = "desk: started ";
pub const BETA_CLOSED: &str = "desk-client beta: closed";
const GAMMA_IGNORED: &str = "desk-client gamma: close request ignored";
pub const SIGTERM: &str = "desk: SIGTERM to gamma after ";

/// The milliseconds the manager says it waited before it sent SIGTERM.
pub fn sigterm_wait(line: &str) -> Result<u64, String> {
    line.strip_prefix(SIGTERM)
        .and_then(|rest| rest.strip_suffix(" ms"))
        .and_then(|n| n.parse().ok())
        .ok_or_else(|| format!("{line:?} is no SIGTERM line"))
}

/// The point of the panel's launcher `i` (the cell of the launcher is 64 points wide).
fn launcher(i: u32) -> (u32, u32) {
    (i * LAUNCH_W + LAUNCH_W / 2, 12)
}

/// The point of the panel's cell `i` of `count` cells: its middle, in the places where the
/// tablet's axes lose nothing.
fn cell(count: u32, i: u32) -> (u32, u32) {
    let first = LAUNCHED.len() as u32 * LAUNCH_W;
    let width = ((SCREEN.0 - CLOCK_W - first) / count).min(CELL_MAX);
    ((first + i * width + width / 2) / 5 * 5, 10)
}

/// What the person does and the list and the screen each step makes. The tablet's places that
/// need to be exact (the grip of a frame is 4 points wide) are multiples of 5 across and of 25
/// down, where the device's axes scale to the screen without a point lost; the others lie well
/// inside the part they aim at.
pub fn scenario(run: &mut Run, d: &mut Driver) -> Result<(), String> {
    let mut desk = Desk::new();
    // The manager is ready, starts the clients one after the other, and frames each; gamma, the
    // last, has the focus.
    let within = d.within;
    run.expect_line(READY, |l| l == READY, within)?;
    for c in [ALPHA, BETA, GAMMA] {
        desk.add(c);
    }
    step(
        run,
        d,
        "the three clients framed, gamma with the focus",
        &desk,
    )?;

    // A click on the title of beta: the press gives it the focus and the top place, frame and
    // window together.
    click(d.qmp, 480, 50)?;
    desk.focus("beta");
    step(run, d, "the click on the title of beta", &desk)?;

    // A drag of the title of alpha by 50 and 50: window and frame move as one and alpha is on
    // top with the focus.
    drag(d.qmp, (120, 75), (170, 125), 1)?;
    desk.focus("alpha");
    desk.place(
        "alpha",
        Geometry {
            x: ALPHA.g.x + 50,
            y: ALPHA.g.y + 50,
            ..ALPHA.g
        },
    );
    step(run, d, "the drag of the title of alpha", &desk)?;

    // Super and Tab: the window after alpha in the order they were made.
    d.monitor.sendkey("meta_l-tab", Some(100))?;
    desk.cycle(false);
    step(run, d, "Super and Tab", &desk)?;
    // Super, Shift and Tab: back to alpha.
    d.monitor.sendkey("meta_l-shift-tab", Some(100))?;
    desk.cycle(true);
    step(run, d, "Super, Shift and Tab", &desk)?;

    // The cell of gamma in the panel.
    let at = cell(3, 2);
    click(d.qmp, at.0, at.1)?;
    desk.focus("gamma");
    step(run, d, "the click on the cell of gamma", &desk)?;

    // The grip of the bottom right corner of alpha's frame (at 106, 106, 208 by 148 points),
    // dragged by 40 and 25 in a burst of points: alpha is asked for 240 by 145 at most once in a
    // period, answers 240 by 144 (it rounds to 8), and the frame takes the size alpha took.
    drag(d.qmp, (310, 250), (350, 275), 8)?;
    desk.focus("alpha");
    let g = desk.geometry("alpha");
    desk.place(
        "alpha",
        Geometry {
            w: 240,
            h: 144,
            ..g
        },
    );
    step(run, d, "the resize of alpha by its grip", &desk)?;

    // The maximize button of alpha's frame (248 by 172 points at 106, 106): alpha moves to the
    // corner of the work area and fills it (632 by 348, which it rounds to 632 by 344).
    let before = desk.geometry("alpha");
    click(d.qmp, 320, 125)?;
    desk.place(
        "alpha",
        Geometry {
            x: BORDER,
            y: PANEL_H + BAR,
            w: 632,
            h: 344,
        },
    );
    step(run, d, "the maximize button", &desk)?;
    // The button again: alpha goes back to its size and its place.
    click(d.qmp, 600, 25)?;
    desk.place("alpha", before);
    step(run, d, "the maximize button again", &desk)?;

    // The minimize button of beta's frame (at 416, 36, 208 by 138 points): beta is hidden with
    // its frame and the focus goes to the window that had it last.
    click(d.qmp, 560, 50)?;
    desk.focus("beta");
    desk.minimize("beta");
    step(run, d, "the minimize button of beta", &desk)?;
    // The panel's cell of beta brings it back with the focus.
    let at = cell(3, 1);
    click(d.qmp, at.0, at.1)?;
    desk.restore("beta");
    step(run, d, "the cell of the minimized beta", &desk)?;

    // The launchers of the panel start the programs of the launch list, one after the other;
    // after the last there are sixteen windows: the panel, seven frames, seven windows with a
    // frame and the dock.
    for (i, c) in LAUNCHED.iter().enumerate() {
        let at = launcher(i as u32);
        click(d.qmp, at.0, at.1)?;
        desk.add(*c);
        let what = format!("the launcher of {}", c.name);
        step(run, d, &what, &desk)?;
    }

    // The close button of beta (at 416, 36, 208 by 138 points): beta is asked, closes, and the
    // focus goes to the window that had it before.
    click(d.qmp, 610, 50)?;
    run.expect_seen(BETA_CLOSED, within)?;
    desk.focus("beta");
    desk.remove("beta");
    step(run, d, "the close button of beta", &desk)?;

    // Gamma gets the focus from its cell, and Super and Q asks it, which ignores the request:
    // SIGTERM after 5 s.
    let at = cell(7, 1);
    click(d.qmp, at.0, at.1)?;
    desk.focus("gamma");
    step(run, d, "the click on the cell of gamma again", &desk)?;
    d.monitor.sendkey("meta_l-q", Some(100))?;
    run.expect_seen(GAMMA_IGNORED, within)?;
    let line = run.expect_line(SIGTERM, |l| l.starts_with(SIGTERM), within)?;
    let waited = sigterm_wait(&line)?;
    if !(5000..8000).contains(&waited) {
        return Err(format!(
            "SIGTERM came after {waited} ms, 5000 to 8000 expected"
        ));
    }
    desk.remove("gamma");
    step(run, d, "the end of gamma", &desk)?;

    // The minimize button of eta's frame (at 26, 266, 178 by 98 points): eta is hidden with its
    // frame. The manager that starts again shows every window (a hidden one stays hidden in the
    // service for good otherwise, with a frame and a cell nobody can bring back).
    click(d.qmp, 140, 285)?;
    desk.focus("eta");
    desk.minimize("eta");
    step(run, d, "the minimize button of eta", &desk)?;

    // Super and Escape end the manager; the record starts it again, and the windows that are
    // open, eta among them, are framed as new ones and shown, with no client started.
    d.monitor.sendkey("meta_l-esc", Some(100))?;
    run.expect_line(QUIT, |l| l == QUIT, within)?;
    run.expect_line(RESTARTED, |l| l.starts_with(RESTARTED), within)?;
    run.expect_line(READY, |l| l == READY, within)?;
    desk.restart();
    step(
        run,
        d,
        "the manager that started again framed the open windows",
        &desk,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The launch list of the image holds the programs of `LAUNCHED`, each a line of a program
    /// of the probe's client with the name, the place, the size and the colour.
    #[test]
    fn the_launch_list_is_the_launched_clients() {
        let text = std::str::from_utf8(CONF).unwrap();
        let lines: Vec<&str> = text
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
            .collect();
        assert_eq!(lines.len(), LAUNCHED.len());
        for (line, c) in lines.iter().zip(LAUNCHED) {
            let g = c.g;
            assert_eq!(
                *line,
                format!(
                    "{} /bin/desk-client {} {} {} {} {} {}{}",
                    c.name,
                    c.name,
                    g.x,
                    g.y,
                    g.w,
                    g.h,
                    c.colour,
                    if c.resizable { " resizable" } else { "" }
                )
            );
        }
    }

    /// Every window of the probe fits the screen with its frame below the panel and clears the
    /// buttons of beta's bar, which the probe clicks while the others are open.
    #[test]
    fn the_windows_fit_and_leave_beta_s_buttons_clear() {
        let beta = BETA.g;
        // The three buttons of the bar: 72 points at its right end, 24 down.
        let buttons = (
            beta.x + beta.w + BORDER - 3 * BAR..beta.x + beta.w + BORDER,
            beta.y - BAR..beta.y,
        );
        for c in [ALPHA, BETA, GAMMA].into_iter().chain(LAUNCHED) {
            let g = c.g;
            assert!(g.x + g.w <= SCREEN.0 && g.y + g.h <= SCREEN.1, "{}", c.name);
            let (x0, y0, x1, y1) = if c.framed {
                assert!(g.x >= BORDER && g.y >= PANEL_H + BAR, "{}", c.name);
                (
                    g.x - BORDER,
                    g.y - BAR,
                    g.x + g.w + BORDER,
                    g.y + g.h + BORDER,
                )
            } else {
                assert!(g.w + 2 * BORDER > SCREEN.0, "{} fits a frame", c.name);
                (g.x, g.y, g.x + g.w, g.y + g.h)
            };
            assert!(x1 <= SCREEN.0 && y1 <= SCREEN.1, "{}", c.name);
            if c.name != "beta" {
                let apart = x1 <= buttons.0.start
                    || x0 >= buttons.0.end
                    || y1 <= buttons.1.start
                    || y0 >= buttons.1.end;
                assert!(apart, "{} covers beta's buttons", c.name);
            }
        }
    }

    /// The tablet's points of the scenario lie where they aim.
    #[test]
    fn the_points_of_the_scenario_aim_at_the_parts_they_name() {
        // The panel's launchers and cells.
        assert_eq!(launcher(0), (32, 12));
        assert_eq!(launcher(4), (288, 12));
        // Three cells of 82 points after the five launchers (x 320): gamma's is 484 to 565.
        let g = cell(3, 2);
        assert!((484..566).contains(&g.0));
        let b = cell(3, 1);
        assert!((402..484).contains(&b.0));
        // Seven cells of 35: gamma's, the second, is 355 to 389.
        assert!((355..390).contains(&cell(7, 1).0));
        // The grip of alpha's frame (106, 106, 208 by 148 after the drag): the right strip
        // is x 310 to 313 and the bottom strip y 250 to 253.
        let frame = (
            ALPHA.g.x + 50 - BORDER,
            ALPHA.g.y + 50 - BAR,
            ALPHA.g.w + 2 * BORDER,
            ALPHA.g.h + BAR + BORDER,
        );
        assert_eq!(frame, (106, 106, 208, 148));
        assert!(310 >= frame.0 + frame.2 - BORDER && 250 >= frame.1 + frame.3 - BORDER);
        // The maximize button of the frame after the resize (248 wide): 200 to 223 from the left.
        assert!((106 + 200..106 + 224).contains(&320));
        // And of the maximized frame (640 wide): 592 to 615.
        assert!((592..616).contains(&600));
        // The minimize button of beta's frame (208 wide at 416): 136 to 159.
        assert!((416 + 136..416 + 160).contains(&560));
        // Its close button: 184 to 207, and its title: up to 135.
        assert!((416 + 184..416 + 208).contains(&610));
        assert!((416..416 + 136).contains(&480));
        // The title of alpha before the drag (56, 56): up to 135 across and 23 down.
        assert!((56..56 + 136).contains(&120) && (56..56 + 24).contains(&75));
    }

    #[test]
    fn the_list_names_each_window_below_the_panel() {
        let mut desk = Desk::new();
        desk.add(ALPHA);
        desk.add(GAMMA);
        assert_eq!(
            desk.state(),
            "frame(alpha)@56,56/208x148/s; alpha@60,80/200x120/s; \
             frame(gamma)@96,206/188x128/s; gamma@100,230/180x100/sf; panel@0,0/640x24/s"
        );
        assert_eq!(Desk::new().state(), "panel@0,0/640x24/s");
        assert_eq!(
            desk.panel(),
            "clock=12:00 launch=delta,epsilon,zeta,eta,dock cells=alpha,gamma:f"
        );
    }

    #[test]
    fn a_window_with_no_frame_has_one_line_and_a_minimized_window_no_flags() {
        let mut desk = Desk::new();
        desk.add(ALPHA);
        desk.add(LAUNCHED[4]);
        desk.minimize("alpha");
        assert_eq!(
            desk.state(),
            "frame(alpha)@56,56/208x148/; alpha@60,80/200x120/; dock@0,330/640x60/sf; panel@0,0/640x24/s"
        );
        assert_eq!(
            desk.panel(),
            "clock=12:00 launch=delta,epsilon,zeta,eta,dock cells=alpha:h,dock:f"
        );
    }

    #[test]
    fn focus_raises_and_goes_back_to_the_window_that_had_it_last() {
        let mut desk = Desk::new();
        for c in [ALPHA, BETA, GAMMA] {
            desk.add(c);
        }
        desk.focus("alpha");
        assert_eq!(desk.focus, Some("alpha"));
        assert_eq!(desk.stack.last().unwrap().client.name, "alpha");
        // Alpha goes: the one before it, gamma, has the focus.
        desk.remove("alpha");
        assert_eq!(desk.focus, Some("gamma"));
        // Gamma is minimized: beta has it, and Super and Tab skip gamma.
        desk.minimize("gamma");
        assert_eq!(desk.focus, Some("beta"));
        desk.cycle(false);
        assert_eq!(desk.focus, Some("beta"));
        desk.restore("gamma");
        assert_eq!(desk.focus, Some("gamma"));
        desk.cycle(false);
        assert_eq!(desk.focus, Some("beta"));
        desk.cycle(true);
        assert_eq!(desk.focus, Some("gamma"));
        // The last window going leaves none with the focus.
        desk.remove("gamma");
        desk.remove("beta");
        assert_eq!(desk.focus, None);
        assert_eq!(desk.state(), "panel@0,0/640x24/s");
    }

    #[test]
    fn a_manager_that_starts_again_keeps_the_stack_and_gives_the_top_window_the_focus() {
        let mut desk = Desk::new();
        for c in [ALPHA, BETA, GAMMA] {
            desk.add(c);
        }
        desk.focus("alpha");
        desk.minimize("gamma");
        desk.restart();
        assert_eq!(desk.cells, ["beta", "gamma", "alpha"]);
        assert_eq!(desk.focus, Some("alpha"));
        assert!(desk.stack.iter().all(|p| p.shown));
    }

    #[test]
    fn the_wait_before_sigterm_is_read_from_its_line() {
        assert_eq!(
            sigterm_wait("desk: SIGTERM to gamma after 5001 ms"),
            Ok(5001)
        );
        assert!(sigterm_wait("desk: SIGTERM to gamma after x ms").is_err());
        assert!(sigterm_wait("desk: closing gamma").is_err());
    }
}
