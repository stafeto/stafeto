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
    list.push(("screen", "screen", SVC_STACK_SIZE, screen));
    if flood {
        list.push(("console-flood", "console-flood", SVC_STACK_SIZE, &[]));
    }
    Box::leak(list.into_boxed_slice())
}

const INIT: &[&str] = &["table-screen"];
const INIT_FLOOD: &[&str] = &["table-screen", "screen-flood"];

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
    fn start(name: &str, programs: &'static [ImageProgram], node: bool) -> Result<Boot, String> {
        let kernel = probe_kernel(programs)?;
        let image = build_boot_image(
            Box::leak(format!("boot-screen-{name}.img").into_boxed_str()),
            programs,
            BOOT_PROFILE,
        )?;
        let scratch = Scratch::new()?;
        let dir = target_dir().join("screen-probe");
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let mut cmd = qemu::on_cpus(2, || {
            qemu::command(&qemu::VIRT, &kernel.image, Some(&image))
        });
        cmd.args(["-display", "none", "-serial", "stdio", "-monitor"]);
        cmd.arg(format!(
            "unix:{},server=on,wait=off",
            scratch.socket().display()
        ));
        cmd.args(["-device", "bochs-display,addr=05.0"]);
        if node {
            let tree = crate::pi5::with_framebuffer(
                // QEMU writes the CPUs of the machine into its tree.
                &qemu::on_cpus(2, || {
                    crate::device_tree::dump(&dir.join(format!("{name}-virt.dtb")))
                })?,
                &layout()?,
            )?;
            let dtb = dir.join(format!("{name}.dtb"));
            std::fs::write(&dtb, tree).map_err(|e| format!("{}: {e}", dtb.display()))?;
            cmd.arg("-dtb").arg(&dtb);
        }
        let run = qemu::Run::start(cmd, qemu::Input::Null)?;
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

    /// Waits until the screen shows the picture of the transcript; an error says how it
    /// differs after `time`.
    fn shows_the_log(&mut self, time: Duration) -> Result<(), String> {
        let until = Instant::now() + time;
        loop {
            self.listen(Duration::from_millis(500));
            match self.differs()? {
                None => return Ok(()),
                Some(how) if Instant::now() > until => return Err(how),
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

/// The boot with the buffer: the screen shows the log.
fn shows(name: &str, screen: &'static [&'static str]) -> Result<Vec<String>, String> {
    let mut boot = Boot::start(name, with(INIT, screen, false), true)?;
    let driven = (|| {
        boot.run
            .expect("screen: 1920x1080 r5g6b5, 160x45 characters", BOOT_TIMEOUT)?;
        boot.shows_the_log(Duration::from_secs(20))
    })();
    let lines = boot.run.text();
    boot.run.stop();
    driven.map(|()| lines)
}

/// The first instance ends at 8 s; the second shows the log again.
fn restarts(name: &str, screen: &'static [&'static str]) -> Result<(), String> {
    let mut boot = Boot::start(name, with(INIT, screen, false), true)?;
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

/// Without the node the service says so and stays.
fn stays(name: &str, screen: &'static [&'static str]) -> Result<(), String> {
    let mut boot = Boot::start(name, with(INIT, screen, false), false)?;
    let driven = boot.run.expect("screen: no framebuffer", BOOT_TIMEOUT);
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

/// Under the flood: the share of its CPU the service takes, per mille, the highest of the
/// reports.
fn flooded() -> Result<u64, String> {
    let mut boot = Boot::start("flood", with(INIT_FLOOD, &["probe-cpu"], true), true)?;
    let driven = boot.run.expect("screen: 1920x1080", BOOT_TIMEOUT);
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

/// The share the flood may reach, per mille: a tenth and what the last step of a span adds.
const SHARE_MAX: u64 = 120;

/// The boot of a planted fault that the probe must see.
fn caught(name: &str, result: Result<(), String>) -> Result<(), String> {
    match result {
        Err(how) => {
            println!("screen-probe break: {name} is seen: {how}");
            Ok(())
        }
        Ok(()) => Err(format!("screen-probe break: {name} is not seen")),
    }
}

/// The lines the console's driver owes the serial port, whatever else reads the log.
fn whole(lines: &[String]) -> Result<(), String> {
    const OWED: [&str; 4] = [
        "init: services started",
        "screen: 1920x1080",
        "screen: serve runs under its budget",
        "cpu 0      MPIDR",
    ];
    match OWED
        .iter()
        .find(|want| !lines.iter().any(|line| line.contains(*want)))
    {
        Some(lost) => Err(format!("the serial port lost `{lost}`")),
        None => Ok(()),
    }
}

/// `cargo xtask screen-probe [break]`.
pub fn run(args: &[String]) -> Result<(), String> {
    match args {
        [] => {}
        [mode] if mode == "break" => {
            caught(
                "break-screen-log-seen",
                shows("seen", &["break-screen-log-seen"]).and_then(|lines| whole(&lines)),
            )?;
            caught(
                "break-screen-needs-fb",
                stays("needs", &["break-screen-needs-fb"]),
            )?;
            return caught(
                "break-screen-no-redraw",
                restarts("redraw", &["probe-crash", "break-screen-no-redraw"]),
            );
        }
        _ => return Err("screen-probe: usage: cargo xtask screen-probe [break]".into()),
    }
    whole(&shows("boot", &[])?)?;
    restarts("restart", &["probe-crash"])?;
    stays("none", &[])?;
    let share = flooded()?;
    if share > SHARE_MAX {
        return Err(format!(
            "screen-probe: under the flood the service took {share} per mille of its CPU"
        ));
    }
    println!(
        "screen-probe: the screen shows the log, again after a restart; without a buffer the service stays; under the flood it takes {share} per mille of its CPU"
    );
    Ok(())
}
