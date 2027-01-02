// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask screen-probe [break]`: the console on the screen (services/screen, stafeto#1620
//! step 3) on QEMU's virt machine with `bochs-display` in the place of the firmware's buffer.
//!
//! The screenshot must equal the picture the host draws from the serial transcript with the
//! service's own code (`screen::render`): after the boot, and again after the service ended
//! and init started it anew. Without the node the service says so and stays. Under a program
//! that writes to the log without end the service says the CPU time it took, which must stay
//! near a tenth of its CPU, and init must hear it all the while. With `break` each planted
//! fault must be seen.

use super::*;
use crate::gpu_probe::Scratch;
use crate::monitor::{Monitor, Ppm};
use std::path::Path;
use std::time::{Duration, Instant};
use textscreen::{Cell, Format, Layout};

/// The programs of an image of the probe: init with the features `init`, the console, the
/// service with the features `screen` and, for the flood, the writer.
fn with(
    init: &'static [&'static str],
    screen: &'static [&'static str],
    flood: bool,
) -> &'static [ImageProgram] {
    let mut list: Vec<ImageProgram> = vec![
        ("init", "init", INIT_STACK_SIZE, init),
        ("uart", "uart", UART_STACK_SIZE, &[]),
    ];
    list.push(("screen", "screen", SCREEN_STACK_SIZE, screen));
    if flood {
        list.push(("console-flood", "console-flood", SVC_STACK_SIZE, &[]));
    }
    Box::leak(list.into_boxed_slice())
}

const INIT: &[&str] = &["table-screen"];
const INIT_FLOOD: &[&str] = &["table-screen", "screen-flood"];
const INIT_COUNT: &[&str] = &["table-screen", "screen-count"];
/// The numbered lines of the role `n` of tests/console-flood.
const COUNTED: u32 = 400;

/// The node of the buffer in the tree of a boot.
#[derive(Clone, Copy, PartialEq)]
enum Node {
    Whole,
    /// Its `reg` is shorter than the picture.
    Short,
    None,
}

/// The picture of the double: 1920x1080 in 16 bits with lines of 1984 pixels (the start writes
/// of init's table).
fn layout() -> Result<Layout, String> {
    Layout::new(1920, 1080, 3968, Format::R5g6b5).ok_or_else(|| "screen-probe: the layout".into())
}

/// A run of an image with the display, with the node of the buffer in the tree or without.
struct Boot {
    run: qemu::Run,
    monitor: Monitor,
    scratch: Scratch,
}

impl Boot {
    fn start(
        name: &str,
        programs: &'static [ImageProgram],
        node: Node,
        cpus: usize,
    ) -> Result<Boot, String> {
        let kernel = probe_kernel(programs)?;
        let image = build_boot_image(
            Box::leak(format!("boot-screen-{name}.img").into_boxed_str()),
            programs,
            BOOT_PROFILE,
        )?;
        Boot::launch(name, &kernel.image, &image, node, cpus, &[])
    }

    /// A boot of `kernel` with `image`.
    fn launch(
        name: &str,
        kernel: &Path,
        image: &Path,
        node: Node,
        cpus: usize,
        devices: &[&str],
    ) -> Result<Boot, String> {
        let scratch = Scratch::new()?;
        let dir = target_dir().join("screen-probe");
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let mut cmd = qemu::on_cpus(cpus, || qemu::command(&qemu::VIRT, kernel, Some(image)));
        cmd.args(["-display", "none", "-serial", "stdio", "-monitor"]);
        cmd.arg(format!(
            "unix:{},server=on,wait=off",
            scratch.socket().display()
        ));
        cmd.args(["-device", "bochs-display,addr=05.0"]);
        cmd.args(devices);
        if node != Node::None {
            let tree = crate::pi5::with_framebuffer(
                // QEMU writes the CPUs of the machine into its tree.
                &qemu::on_cpus(cpus, || {
                    crate::device_tree::dump(&dir.join(format!("{name}-virt.dtb")))
                })?,
                &layout()?,
                node == Node::Short,
            )?;
            let dtb = dir.join(format!("{name}.dtb"));
            std::fs::write(&dtb, tree).map_err(|e| format!("{}: {e}", dtb.display()))?;
            cmd.arg("-dtb").arg(&dtb);
        }
        let run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
        let monitor = Monitor::connect(&scratch.socket(), Duration::from_secs(20))?;
        Ok(Boot {
            run,
            monitor,
            scratch,
        })
    }

    /// Reads what the machine says for `time`.
    fn listen(&mut self, time: Duration) {
        // A line that never comes: the wait takes in the output and ends with the time.
        let _ = self.run.expect("\u{1}", time);
    }

    /// The first difference between the screen and the picture of the transcript so far.
    fn differs(&mut self) -> Result<Option<String>, String> {
        let layout = layout()?;
        let shot = self.monitor.screendump(&self.scratch.picture())?;
        Ok(compare(&shot, &layout, &log_text(&self.run.text())))
    }

    /// Waits until the screen shows the picture of `text` and the cursor.
    fn shows(&mut self, text: &str, time: Duration) -> Result<(), String> {
        let layout = layout()?;
        let until = Instant::now() + time;
        loop {
            self.listen(Duration::from_millis(500));
            let shot = self.monitor.screendump(&self.scratch.picture())?;
            match compare(&shot, &layout, text) {
                None => return Ok(()),
                Some(how) if Instant::now() > until => {
                    return Err(format!("the screen does not show {text:?}: {how}"));
                }
                Some(_) => {}
            }
        }
    }

    /// Waits until the screen shows the picture of the transcript; an error says how it
    /// differs after `time`.
    fn shows_the_log(&mut self, time: Duration) -> Result<(), String> {
        let until = Instant::now() + time;
        loop {
            self.listen(Duration::from_millis(500));
            match self.differs()? {
                None => return Ok(()),
                Some(how) if Instant::now() > until => {
                    return Err(format!("the screen differs from the log: {how}"));
                }
                Some(_) => {}
            }
        }
    }
}

/// The lines of the serial transcript that are records of the kernel log, each with its line
/// feed. The console's driver writes the line of its port past the log.
fn log_text(lines: &[String]) -> String {
    lines
        .iter()
        .filter(|line| !line.is_empty() && !line.starts_with("uart: pl011 at "))
        .flat_map(|line| [line.as_str(), "\n"])
        .collect()
}

/// The first pixel of the screenshot that differs from the picture of `text`.
fn compare(shot: &Ppm, layout: &Layout, text: &str) -> Option<String> {
    let (width, height) = (layout.width() as usize, layout.height() as usize);
    if (shot.width, shot.height) != (width, height) {
        return Some(format!("the screen is {}x{}", shot.width, shot.height));
    }
    let mut buf = vec![0; layout.size()];
    let mut cells = vec![Cell::BLANK; screen::CELLS];
    screen::render(layout, text.as_bytes(), &mut buf, &mut cells);
    let want = crate::pi5::rgb_of(layout, &buf);
    let wrong = shot
        .rgb
        .chunks(3)
        .zip(want.chunks(3))
        .position(|(a, b)| a != b);
    wrong.map(|at| {
        keep(width, height, &shot.rgb, &want, text);
        format!(
            "pixel {},{} is not the picture's of the log",
            at % width,
            at / width
        )
    })
}

/// The screenshot, the picture of the log and the text of a difference, in
/// `target/screen-probe`.
fn keep(width: usize, height: usize, shot: &[u8], want: &[u8], text: &str) {
    let dir = target_dir().join("screen-probe");
    let ppm = |rgb: &[u8]| {
        [
            format!("P6\n{width} {height}\n255\n").into_bytes(),
            rgb.to_vec(),
        ]
        .concat()
    };
    for (name, bytes) in [
        ("screen.ppm", ppm(shot)),
        ("expected.ppm", ppm(want)),
        ("log.txt", text.as_bytes().to_vec()),
    ] {
        let _ = std::fs::write(dir.join(name), bytes);
    }
}

/// The boot with the buffer on `cpus` CPUs: the screen shows the log.
fn shows(name: &str, screen: &'static [&'static str], cpus: usize) -> Result<(), String> {
    let mut boot = Boot::start(name, with(INIT, screen, false), Node::Whole, cpus)?;
    let driven = (|| {
        boot.run
            .expect("screen: 1920x1080 r5g6b5, 160x45 characters", BOOT_TIMEOUT)?;
        boot.shows_the_log(Duration::from_secs(20))
    })();
    boot.run.stop();
    driven
}

/// The serial port carries every numbered line while the service reads the log, and the screen
/// shows the log at their end.
fn counts(name: &str, screen: &'static [&'static str]) -> Result<(), String> {
    let mut boot = Boot::start(name, with(INIT_COUNT, screen, true), Node::Whole, 2)?;
    let driven = boot.run.expect("screen-count done", BOOT_TIMEOUT);
    boot.listen(Duration::from_secs(2));
    let lines = boot.run.text();
    let lost = (0..COUNTED)
        .filter(|n| {
            let line = format!("screen-count n{n:04}");
            !lines.iter().any(|l| l == &line)
        })
        .count();
    let shown = driven.and_then(|()| {
        if lost > 0 {
            return Err(format!(
                "the serial port lost {lost} of {COUNTED} numbered lines"
            ));
        }
        boot.shows_the_log(Duration::from_secs(20))
    });
    boot.run.stop();
    shown
}

/// The first instance ends at 8 s; the second shows the log again.
fn restarts(name: &str, screen: &'static [&'static str]) -> Result<(), String> {
    let mut boot = Boot::start(name, with(INIT, screen, false), Node::Whole, 2)?;
    let driven = (|| {
        boot.run
            .expect("screen: probe, the first instance ends", BOOT_TIMEOUT)?;
        // The line of the second instance.
        boot.run.expect("screen: 1920x1080", BOOT_TIMEOUT)?;
        boot.shows_the_log(Duration::from_secs(20))
    })();
    boot.run.stop();
    driven
}

/// Without a buffer the service says why and stays.
fn stays(name: &str, screen: &'static [&'static str], node: Node, why: &str) -> Result<(), String> {
    let mut boot = Boot::start(name, with(INIT, screen, false), node, 2)?;
    let driven = boot
        .run
        .expect(&format!("screen: no framebuffer ({why})"), BOOT_TIMEOUT);
    boot.listen(Duration::from_secs(5));
    let lines = boot.run.text();
    boot.run.stop();
    driven?;
    match lines
        .iter()
        .find(|line| line.starts_with("init: screen ended"))
    {
        Some(line) => Err(format!("screen-probe: the service did not stay: {line}")),
        None => Ok(()),
    }
}

/// The CPU time and the span of a report line of the service, in microseconds.
fn report(line: &str) -> Option<(u64, u64)> {
    let mut words = line.strip_prefix("screen: cpu ")?.split(' ');
    let ran = words.next()?.parse().ok()?;
    let span = words.nth(2)?.parse().ok()?;
    Some((ran, span))
}

/// The records a line of the serial driver says were lost.
fn lost(line: &str) -> Option<u64> {
    let rest = line.strip_prefix("[kernel log: ")?;
    rest.split(' ').next()?.parse().ok()
}

/// The flood with the picture or without it (the service of a boot with no node stays and reads
/// nothing): how many lines the serial port carried and how many records it was told were
/// lost. Gives the lines of the run.
fn flood(node: Node) -> Result<Vec<String>, String> {
    let (name, how, ready) = match node {
        Node::None => ("quiet", "without", "screen: no framebuffer"),
        _ => ("flood", "with", "screen: 1920x1080"),
    };
    let mut boot = Boot::start(name, with(INIT_FLOOD, &["probe-cpu"], true), node, 2)?;
    let driven = boot.run.expect(ready, BOOT_TIMEOUT);
    // The flood lasts 60 s; its reports may be lost with the rest of the ring, so the probe
    // listens past its end.
    boot.listen(Duration::from_secs(75));
    let lines = boot.run.text();
    boot.run.stop();
    driven?;
    if let Some(line) = lines.iter().find(|line| {
        line.starts_with("init: screen ended")
            || line.contains("missed its heartbeat")
            || line.contains("silent")
            || line.contains("panic")
    }) {
        return Err(format!("screen-probe: under the flood: {line}"));
    }
    let written = lines.iter().filter(|line| *line == "y").count();
    let lost_records: u64 = lines.iter().filter_map(|line| lost(line)).sum();
    println!(
        "screen-probe: under the flood {how} the picture: {written} lines on the serial port, {lost_records} records lost"
    );
    Ok(lines)
}

/// Under the flood: the share of its CPU the service takes, per mille, the highest of the
/// reports.
fn flooded() -> Result<u64, String> {
    flood(Node::None)?;
    let lines = flood(Node::Whole)?;
    let reports: Vec<(u64, u64)> = lines.iter().filter_map(|line| report(line)).collect();
    for (ran, span) in &reports {
        println!("screen-probe: under the flood: {ran} us of CPU in {span} us");
    }
    reports
        .iter()
        .map(|&(ran, span)| ran * 1000 / span.max(1))
        .max()
        .ok_or_else(|| "screen-probe: the service told no CPU time".into())
}

/// The share the flood may reach, per mille: the fifth of a CPU that the two rests of the
/// service allow (`screen::PAUSE`) and what the last step of a span adds. Its budget, a tenth,
/// bounds the time at its own level; the rest runs at level 1, on a CPU nobody else wants.
const SHARE_MAX: u64 = 220;

/// The shell image of the board with the console on the screen (`cargo xtask pi5 --hdmi`), on
/// QEMU's double of the board: the shell comes up beside the service and the picture holds
/// text. The serial port carries the shell too, so the picture is not held to it; it is left in
/// `target/screen-probe/screen.ppm` to be looked at.
fn board_shell() -> Result<(), String> {
    let (kernel, image) = crate::pi5::screen_qemu_images()?;
    let mut boot = Boot::launch("pi5", &kernel.image, &image, Node::Whole, 4, &[])?;
    let lit = (|| {
        boot.run.expect("screen: 1920x1080", BOOT_TIMEOUT)?;
        boot.run.expect("# ", BOOT_TIMEOUT)?;
        boot.listen(Duration::from_secs(5));
        let shot = boot.monitor.screendump(&boot.scratch.picture())?;
        let path = target_dir().join("screen-probe").join("screen.ppm");
        std::fs::copy(boot.scratch.picture(), &path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok::<usize, String>(shot.rgb.chunks(3).filter(|p| p != &[0, 0, 0]).count())
    })();
    let lines = boot.run.text();
    boot.run.stop();
    if let Some(line) = lines
        .iter()
        .find(|line| line.starts_with("init: screen ended"))
    {
        return Err(format!("screen-probe pi5: {line}"));
    }
    let lit = lit?;
    if lit < 10_000 {
        return Err(format!("screen-probe pi5: {lit} pixels are lit"));
    }
    println!("screen-probe pi5: the shell is up and {lit} pixels of the screen are lit");
    Ok(())
}

/// The image with a shell on the screen and a keyboard (`screen-probe shell`).
pub const SHELL_IMAGE: &str = "boot-screen-shell.img";

/// The programs of that image: the shell image's, the service and the input service's.
fn shell_screen_programs(screen: &'static [&'static str]) -> &'static [ImageProgram] {
    let mut list = shell_programs().to_vec();
    for program in &mut list {
        if program.0 == "tty" {
            program.3 = &["probe-crash"];
        }
    }
    list[0] = (
        "init",
        "init",
        INIT_STACK_SIZE,
        &["table-screen", "screen-shell"],
    );
    // The shell's side of the service is in this image alone.
    let screen = [screen, &["shell"]].concat().leak();
    list.push(("screen", "screen", SCREEN_STACK_SIZE, screen));
    list.push((
        "virtio-input",
        "virtio-input",
        crate::input_probe::INPUT_STACK_SIZE,
        &["probe-crash"],
    ));
    Box::leak(list.into_boxed_slice())
}

/// The keys of QEMU's monitor that type `c` on a US keyboard.
fn key_of(c: char) -> Result<String, String> {
    let shifted = |name: &str| format!("shift-{name}");
    Ok(match c {
        'a'..='z' | '0'..='9' => c.to_string(),
        'A'..='Z' => shifted(&c.to_ascii_lowercase().to_string()),
        ' ' => "spc".into(),
        '\n' => "ret".into(),
        '-' => "minus".into(),
        ':' => "shift-semicolon".into(),
        ']' => "bracket_right".into(),
        '[' => "bracket_left".into(),
        '&' => "shift-7".into(),
        '\\' => "backslash".into(),
        '=' => "equal".into(),
        '/' => "slash".into(),
        '.' => "dot".into(),
        ';' => "semicolon".into(),
        '\'' => "apostrophe".into(),
        '>' => shifted("dot"),
        '<' => shifted("comma"),
        '+' => shifted("equal"),
        '%' => shifted("5"),
        '$' => shifted("4"),
        '*' => shifted("8"),
        '(' => shifted("9"),
        ')' => shifted("0"),
        other => return Err(format!("screen-probe: no key types {other:?}")),
    })
}

impl Boot {
    fn press(&mut self, key: &str) -> Result<(), String> {
        self.monitor.sendkey(key, Some(20))?;
        std::thread::sleep(Duration::from_millis(50));
        Ok(())
    }

    /// Keeps the picture of this moment under `name` in target/screen-probe, to be looked at.
    fn keep(&mut self, name: &str) -> Result<(), String> {
        self.monitor.screendump(&self.scratch.picture())?;
        let path = target_dir().join("screen-probe").join(name);
        std::fs::copy(self.scratch.picture(), path).map_err(|e| format!("{name}: {e}"))?;
        Ok(())
    }

    fn types(&mut self, text: &str) -> Result<(), String> {
        for c in text.chars() {
            self.press(&key_of(c)?)?;
        }
        Ok(())
    }
}

/// The shell on the screen: what is typed on the keyboard runs in it, its terminal has the size
/// of the picture, Ctrl-C ends a command, the picture shows what it wrote, and the serial shell
/// lives beside it. The lines `>/dev/console` carry its answers to the serial port.
fn shell_on_screen(screen: &'static [&'static str], costs: bool) -> Result<(), String> {
    relibc()?;
    busybox_build()?;
    nano_build()?;
    bash_build()?;
    let programs = shell_screen_programs(screen);
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image(SHELL_IMAGE, programs, BOOT_PROFILE)?;
    let mut boot = Boot::launch(
        "shell",
        &kernel.image,
        &image,
        Node::Whole,
        4,
        qemu::KEYBOARD,
    )?;
    let driven = (|| {
        let step = Duration::from_secs(20);
        boot.run.expect("screen: 1920x1080", BOOT_TIMEOUT)?;
        boot.run.expect("# ", BOOT_TIMEOUT)?;
        boot.listen(Duration::from_secs(10));
        // The boot script runs beside the two shells.
        if !boot
            .run
            .text()
            .iter()
            .any(|line| line.ends_with("screen-rc"))
        {
            return Err("screen-probe shell: the boot script did not run".into());
        }
        boot.types("echo key-$((6*7)) >/dev/console\n")?;
        boot.run.expect("key-42", step)?;
        boot.types("stty size >/dev/console\n")?;
        boot.run.expect("45 160", step)?;
        boot.types("sleep 100\n")?;
        boot.listen(Duration::from_secs(2));
        boot.press("ctrl-c")?;
        boot.types("echo after-$((1+1)) >/dev/console\n")?;
        boot.run.expect("after-2", step)?;
        boot.types("PS1='> '\n")?;
        // The image has no `clear`: RIS does its work.
        boot.types("printf '\\033c';echo marker\n")?;
        boot.shows("marker\n> ", step)?;
        // `vi`: the second screen, the cursor keys, and the screen of before after it.
        boot.types("vi /tmp/v\n")?;
        boot.listen(Duration::from_secs(5));
        boot.types("iabc\ndef")?;
        // `vi` takes ESC alone only when nothing follows it for 50 ms: with `up` sooner it
        // drops both as an unknown sequence and stays in insert mode.
        boot.press("esc")?;
        boot.listen(Duration::from_secs(1));
        for key in ["up", "x", "down", "left", "x"] {
            boot.press(key)?;
        }
        boot.listen(Duration::from_secs(2));
        boot.keep("vi.ppm")?;
        boot.types(":wq\n")?;
        boot.listen(Duration::from_secs(3));
        boot.shows("marker\n> vi /tmp/v\n> ", step)?;
        boot.keep("after-vi.ppm")?;
        boot.types("echo vi-$(cat /tmp/v) >/dev/console\n")?;
        boot.run.expect("vi-ab ef", step)?;
        // A file longer than the screen: `G` scrolls to its end, `1G` back.
        boot.types(
            "i=0;while [ $i -lt 100 ];do echo line-$i;i=$((i+1));done >/tmp/long;vi /tmp/long\n",
        )?;
        boot.listen(Duration::from_secs(5));
        boot.types("Gkkdd")?;
        boot.listen(Duration::from_secs(2));
        boot.keep("vi-long.ppm")?;
        boot.types(":wq\n")?;
        boot.listen(Duration::from_secs(3));
        boot.types("n=0;while read l;do n=$((n+1));done </tmp/long;echo long-$n >/dev/console\n")?;
        boot.run.expect("long-99", step)?;
        // The picture after a flood is that of all its lines: no last state is lost.
        boot.types("printf '\\033c';i=0;while [ $i -lt 2000 ];do echo f$i;i=$((i+1));done\n")?;
        let flood: String = (0..2000)
            .map(|i| format!("f{i}\n"))
            .chain(["> ".into()])
            .collect();
        boot.shows(&flood, step)?;
        // Ctrl-C answers while a flood runs.
        // The signal comes at another point of the shell's loop each round: a lock of the C
        // library a jump left taken hangs a later one (#1951).
        for round in 0..20u64 {
            boot.types("while :;do echo flood;done\n")?;
            boot.listen(Duration::from_millis(1500 + round * 37));
            boot.press("ctrl-c")?;
            boot.types(&format!("echo stop-{round}-$((1+1)) >/dev/console\n"))?;
            boot.run
                .expect(&format!("stop-{round}-2"), step)
                .map_err(|e| format!("round {round} of Ctrl-C in a flood: {e}"))?;
        }
        // A program that asks where the cursor is, over and over, and reads no answer leaves
        // Ctrl-C its way to the terminal.
        boot.types("i=0;while [ $i -lt 1000 ];do printf '\\033[6n';i=$((i+1));done;sleep 100\n")?;
        boot.listen(Duration::from_secs(20));
        boot.press("ctrl-c")?;
        boot.listen(Duration::from_secs(2));
        boot.types("echo free-$((1+1)) >/dev/console\n")?;
        boot.run.expect("free-2", step)?;
        // The shell of the screen comes back after it ends.
        boot.types("exit\n")?;
        boot.listen(Duration::from_secs(8));
        boot.types("echo back-$((1+2)) >/dev/console\n")?;
        boot.run.expect("back-3", step)?;
        // The serial shell still answers.
        boot.run.send("echo serial-$((2+3))")?;
        boot.run.expect("serial-5", step)?;
        // The input service ends and starts again; the screen's service takes its focus anew.
        boot.press("f12")?;
        boot.run.expect("the probe's F12", step)?;
        boot.listen(Duration::from_secs(8));
        boot.types("echo keys-$((3+4)) >/dev/console\n")?;
        boot.run.expect("keys-7", step)?;
        if costs {
            // The image's shell has no `seq` and no `yes`: loops of built-ins print the lines.
            boot.types(
                "s=$(date +%s);i=0;while [ $i -lt 10000 ];do echo $i;i=$((i+1));done;\
                 echo lines-done $(($(date +%s)-s)) s >/dev/console\n",
            )?;
            boot.run.expect("lines-done", Duration::from_secs(300))?;
            boot.types("echo yes-starts >/dev/console;while :;do echo y;done\n")?;
            boot.run.expect("yes-starts", step)?;
            boot.listen(Duration::from_secs(20));
            // The picture in the middle of the flood, to be looked at.
            boot.keep("yes.ppm")?;
            boot.press("ctrl-c")?;
            boot.types("echo yes-ends >/dev/console\n")?;
            boot.run.expect("yes-ends", step)?;
        }
        // Last, since the terminal service is not started again: the screen's service drops
        // its terminal and goes on.
        boot.press("ctrl-bracket_right")?;
        boot.run.expect("screen: the terminal is gone", step)?;
        boot.listen(Duration::from_secs(12));
        boot.run.expect("screen: cpu ", step)?;
        boot.keep("no-tty.ppm")?;
        if let Some(line) = boot.run.text().iter().find(|line| {
            line.starts_with("init: screen ended") || line.contains("init: screen is silent")
        }) {
            return Err(format!("screen-probe shell: {line}"));
        }
        Ok::<(), String>(())
    })();
    if driven.is_err() && boot.monitor.screendump(&boot.scratch.picture()).is_ok() {
        // The picture at the failure, to be looked at.
        let path = target_dir().join("screen-probe").join("shell.ppm");
        let _ = std::fs::copy(boot.scratch.picture(), path);
    }
    let lines = boot.run.text();
    boot.run.stop();
    if driven.is_err() {
        // What the serial port said, without the periodic reports.
        let said: Vec<&String> = lines
            .iter()
            .filter(|l| !l.contains(" budget serve: ") && !l.starts_with("screen: cpu "))
            .collect();
        for line in &said[said.len().saturating_sub(40)..] {
            println!("screen-probe shell: serial: {line}");
        }
    }
    for line in lines
        .iter()
        .filter(|l| l.contains("lines-done") || l.starts_with("screen: cpu "))
    {
        println!("screen-probe shell: {line}");
    }
    driven
}

/// The two sides of the measure of the picture's cost: the service as it is, and one that
/// reads its shell's terminal and drops the bytes.
const WAYS: [(&str, &[&str]); 2] = [("picture", &[]), ("no screen", &["probe-discard"])];

/// The kernel and the boot image of side `way`, kept from `slow_build` to `slowdown`.
fn slow_files(way: usize) -> (PathBuf, PathBuf) {
    let dir = target_dir().join("screen-probe");
    (
        dir.join(format!("slow-{way}.kernel")),
        dir.join(format!("slow-{way}.img")),
    )
}

/// Builds both sides of the measure, so that `slowdown` compiles nothing.
fn slow_build() -> Result<(), String> {
    relibc()?;
    busybox_build()?;
    nano_build()?;
    bash_build()?;
    for (way, (_, features)) in WAYS.iter().enumerate() {
        let programs = shell_screen_programs(features);
        let kernel = probe_kernel(programs)?;
        let image = build_boot_image(SHELL_IMAGE, programs, BOOT_PROFILE)?;
        let (to_kernel, to_image) = slow_files(way);
        std::fs::create_dir_all(target_dir().join("screen-probe")).map_err(|e| e.to_string())?;
        for (from, to) in [(&kernel.image, to_kernel), (&image, to_image)] {
            std::fs::copy(from, &to).map_err(|e| format!("{}: {e}", to.display()))?;
        }
    }
    Ok(())
}

/// One boot for the measure of the picture's cost: the seconds 10000 lines take on the
/// screen's shell, and the seconds 5000 lines take on the serial shell while the screen's one
/// writes without end.
fn shell_times(way: usize) -> Result<(f64, f64), String> {
    let (kernel, image) = slow_files(way);
    let mut boot = Boot::launch("slow", &kernel, &image, Node::Whole, 4, qemu::KEYBOARD)?;
    let driven = (|| {
        let long = Duration::from_secs(600);
        boot.run.expect("# ", BOOT_TIMEOUT)?;
        boot.listen(Duration::from_secs(10));
        boot.types(
            "i=0;while [ $i -lt 10000 ];do echo $i;i=$((i+1));done;echo lines-done >/dev/console",
        )?;
        let began = std::time::Instant::now();
        boot.press("ret")?;
        boot.run.expect("lines-done", long)?;
        let on_screen = began.elapsed().as_secs_f64();
        boot.types("while :;do echo y;done\n")?;
        boot.listen(Duration::from_secs(5));
        let began = std::time::Instant::now();
        boot.run
            .send("i=0;while [ $i -lt 5000 ];do echo s$i;i=$((i+1));done;echo ser$((1-1))done")?;
        boot.run.expect("ser0done", long)?;
        let on_serial = began.elapsed().as_secs_f64();
        if !boot.run.text().iter().any(|line| line.ends_with("s4999")) {
            return Err("screen-probe slow: the serial port lost the last line".into());
        }
        Ok((on_screen, on_serial))
    })();
    for line in boot
        .run
        .text()
        .iter()
        .filter(|l| l.contains("screen: split "))
    {
        println!("screen-probe slow: {line}");
    }
    boot.run.stop();
    driven
}

/// The picture against a reader with no screen, five runs each way in turn, on the images of
/// `slow_build`.
fn slowdown() -> Result<(), String> {
    const ROUNDS: usize = 5;
    let load = || {
        std::process::Command::new("uptime")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default()
    };
    let mut times = [[Vec::new(), Vec::new()], [Vec::new(), Vec::new()]];
    println!("screen-probe slow: {}", load());
    for round in 0..ROUNDS {
        for turn in 0..WAYS.len() {
            let way = (round + turn) % WAYS.len();
            let (name, _) = WAYS[way];
            let (screen, serial) = shell_times(way)?;
            times[way][0].push(screen);
            times[way][1].push(serial);
            println!(
                "screen-probe slow: round {round}, {name}: 10000 lines on the screen's shell {screen:.2} s, 5000 lines on the serial shell under the flood {serial:.2} s"
            );
        }
    }
    println!("screen-probe slow: {}", load());
    for (way, (name, _)) in WAYS.iter().enumerate() {
        let [screen, serial] = &mut times[way];
        screen.sort_by(f64::total_cmp);
        serial.sort_by(f64::total_cmp);
        println!(
            "screen-probe slow: medians, {name}: screen's shell {:.2} s, serial shell {:.2} s",
            screen[ROUNDS / 2],
            serial[ROUNDS / 2]
        );
    }
    Ok(())
}

/// The boot of a planted fault that the probe must see, by the error `want` names: a machine
/// that does not start or a wait that ends with no line is no proof.
fn caught(name: &str, want: &str, result: Result<(), String>) -> Result<(), String> {
    match result {
        Err(how) if how.contains(want) => {
            println!("screen-probe break: {name} is seen: {how}");
            Ok(())
        }
        Err(how) => Err(format!(
            "screen-probe break: {name}: an error that is not the fault's: {how}"
        )),
        Ok(()) => Err(format!("screen-probe break: {name} is not seen")),
    }
}

/// `cargo xtask screen-probe [break | pi5 | shell [break | costs | slow [build | run]]]`; `pi5`, `shell costs` and
/// `shell slow` are not part of the full run.
pub fn run(args: &[String]) -> Result<(), String> {
    const DIFFERS: &str = "the screen differs from the log";
    const ABSENT: &str = "no node /chosen/framebuffer";
    match args {
        [] => {}
        [mode] if mode == "pi5" => return board_shell(),
        [mode] if mode == "shell" => {
            shell_on_screen(&["probe-cpu"], false)?;
            println!(
                "screen-probe shell: the keyboard drives a shell on the screen, sized 45x160, and the serial shell lives beside it"
            );
            return Ok(());
        }
        [mode, slow] if mode == "shell" && slow == "slow" => {
            slow_build()?;
            return slowdown();
        }
        [mode, slow, part] if mode == "shell" && slow == "slow" && part == "build" => {
            return slow_build();
        }
        [mode, slow, part] if mode == "shell" && slow == "slow" && part == "run" => {
            return slowdown();
        }
        [mode, costs] if mode == "shell" && costs == "costs" => {
            return shell_on_screen(&["probe-cpu"], true);
        }
        [mode, fault] if mode == "shell" && fault == "break" => {
            return caught(
                "break-screen-winsize",
                "45 160",
                shell_on_screen(&["break-screen-winsize"], false),
            );
        }
        [mode] if mode == "break" => {
            caught(
                "break-screen-log-seen",
                // Each line goes to one of the two readers, and whichever comes second lacks it.
                "a line went to one reader",
                counts("seen", &["break-screen-log-seen"]).map_err(|how| {
                    if how.starts_with("the serial port lost") || how.starts_with(DIFFERS) {
                        format!("a line went to one reader: {how}")
                    } else {
                        how
                    }
                }),
            )?;
            caught(
                "break-screen-boot-twice",
                DIFFERS,
                shows("twice", &["break-screen-boot-twice"], 1),
            )?;
            caught(
                "break-screen-needs-fb",
                "did not stay: init: screen ended: exit code 3",
                stays("needs", &["break-screen-needs-fb"], Node::None, ABSENT),
            )?;
            return caught(
                "break-screen-no-redraw",
                DIFFERS,
                restarts("redraw", &["probe-crash", "break-screen-no-redraw"]),
            );
        }
        _ => {
            return Err(
                "screen-probe: usage: cargo xtask screen-probe [break | pi5 | shell [break | costs | slow]]"
                    .into(),
            );
        }
    }
    shows("boot", &[], 2)?;
    shows("one", &[], 1)?;
    counts("count", &[])?;
    restarts("restart", &["probe-crash"])?;
    stays("none", &[], Node::None, ABSENT)?;
    stays("short", &[], Node::Short, "reg does not hold the picture")?;
    let share = flooded()?;
    if share > SHARE_MAX {
        return Err(format!(
            "screen-probe: under the flood the service took {share} per mille of its CPU"
        ));
    }
    println!(
        "screen-probe: the screen shows the log on one CPU and two and again after a restart; the serial port keeps every line; without a buffer the service stays; under the flood it takes {share} per mille of its CPU"
    );
    Ok(())
}
