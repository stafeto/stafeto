// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of the frame buffer of the board (stafeto#1620, step 1; tests/fb-probe).
//!
//! `cargo xtask pi5 --fb-probe` writes the files of the card: init reads the device tree and
//! prints what it says of the buffer, and the program prints the verdict. `--fb-paint` builds
//! the program that also draws a test picture, to be run after the first part found a buffer.
//! `tryboot.txt` asks the firmware for the buffer's node with our own overlay
//! `overlays/stafeto-fb.dtbo`, which turns off `/soc/fb`; `--fb-no-overlay` leaves the board as
//! it boots today, `--fb-hotplug` asks for a buffer with no monitor and `--fb-depth16` for 16
//! bits in a pixel. The image holds init, the console and the probe: nothing feeds the watchdog,
//! so the board is back in its own system by itself after it.
//!
//! `cargo xtask pi5-fb [break]` is the double on QEMU's virt machine: `bochs-display` stands for
//! the firmware's buffer (init sets up its BARs and mode), the node goes into QEMU's own tree,
//! and the screenshot must equal the picture the host draws from the same code, at 1920x1080 in
//! 16 bits with lines of 1984 pixels, in 32 bits and at 1280x720. With `break` init takes the
//! stride from the width (`break-fb-stride`), which the screenshot must show.

use super::*;
use crate::gpu_probe::Scratch;
use crate::monitor::{Monitor, Ppm};
use kboot::fdt::{Builder, Event, Fdt};
use textscreen::{Cell, Format, Layout};

/// The name of the overlay, the file `overlays/NAME.dtbo` of the card.
const OVERLAY: &str = "stafeto-fb";

/// The overlay: `/soc/fb` of the board's tree is turned off, so that the firmware describes its
/// buffer in `/chosen/framebuffer@...` for an operating system to take.
fn overlay() -> Vec<u8> {
    Builder::new()
        .begin("")
        .begin("fragment@0")
        .prop("target-path", b"/soc@107c000000/fb\0")
        .begin("__overlay__")
        .prop("status", b"disabled\0")
        .end()
        .end()
        .end()
        .finish()
}

/// What `tryboot.txt` adds for the buffer.
fn settings(overlay: bool, hotplug: bool, depth: u32) -> String {
    let mut out = String::new();
    if overlay {
        out += &format!(
            "dtoverlay={OVERLAY}\nframebuffer_depth={depth}\nframebuffer_ignore_alpha=1\nmax_framebuffers=1\ndisable_fw_kms_setup=1\n"
        );
    }
    if hotplug {
        out += "hdmi_force_hotplug=1\n";
    }
    out
}

/// The programs of an image of the probe: init with the features `init`, the console and the
/// probe with the features `probe`.
fn with(init: &'static [&'static str], probe: &'static [&'static str]) -> Vec<ImageProgram> {
    let mut list: Vec<ImageProgram> = programs()
        .iter()
        .filter(|p| p.0 == "init" || p.1 == "uart")
        .copied()
        .collect();
    list[0] = ("init", "init", INIT_STACK_SIZE, init);
    list.push(("fb-probe", "fb-probe", SVC_STACK_SIZE, probe));
    list
}

macro_rules! image {
    ($name:ident, $init:expr, $probe:expr) => {
        fn $name() -> &'static [ImageProgram] {
            static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
            LIST.get_or_init(|| with($init, $probe))
        }
    };
}

image!(board_probe, &["table-pi5", "pi5-fb-probe"], &[]);
image!(board_paint, &["table-pi5", "pi5-fb-probe"], &["paint"]);

/// The images of `pi5 --fb-probe` and `--fb-paint`, which go to the board.
#[cfg(test)]
pub(super) fn board_images() -> [(&'static str, &'static [ImageProgram]); 2] {
    [
        ("boot-pi5-fb-probe.img", board_probe()),
        ("boot-pi5-fb-paint.img", board_paint()),
    ]
}
image!(
    qemu_16,
    &["table-pi5", "pi5-qemu", "pi5-fb-probe"],
    &["paint"]
);
image!(
    qemu_32,
    &["table-pi5", "pi5-qemu", "pi5-fb-mode-32"],
    &["paint"]
);
image!(
    qemu_720,
    &["table-pi5", "pi5-qemu", "pi5-fb-mode-720"],
    &["paint"]
);
image!(
    qemu_break,
    &["table-pi5", "pi5-qemu", "pi5-fb-probe", "break-fb-stride"],
    &["paint"]
);

/// `cargo xtask pi5 --fb-probe | --fb-paint ...`.
pub(super) fn board(args: &[String]) -> Result<(), String> {
    const USAGE: &str = "pi5: usage: cargo xtask pi5 (--fb-probe | --fb-paint) [--fb-no-overlay] [--fb-hotplug] [--fb-depth16] [--watchdog SECONDS] [--out DIR]";
    let (mut paint, mut with_overlay, mut hotplug, mut depth) = (false, true, false, 32);
    let (mut watchdog, mut out) = (WATCHDOG_MAX, None::<PathBuf>);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--fb-probe" => {}
            "--fb-paint" => paint = true,
            "--fb-no-overlay" => with_overlay = false,
            "--fb-hotplug" => hotplug = true,
            "--fb-depth16" => depth = 16,
            "--watchdog" => {
                watchdog = args
                    .next()
                    .and_then(|n| n.parse().ok())
                    .filter(|n| (1..=WATCHDOG_MAX).contains(n))
                    .ok_or(format!("--watchdog takes 1 to {WATCHDOG_MAX} seconds"))?;
            }
            "--out" => out = Some(PathBuf::from(args.next().ok_or(USAGE)?)),
            _ => return Err(USAGE.into()),
        }
    }
    if depth == 16 && !with_overlay {
        return Err(
            "pi5: --fb-depth16 goes with the overlay, which --fb-no-overlay leaves out".into(),
        );
    }
    let (name, image, programs) = if paint {
        ("pi5-fb-paint", "boot-pi5-fb-paint.img", board_paint())
    } else {
        ("pi5-fb-probe", "boot-pi5-fb-probe.img", board_probe())
    };
    let out = out.unwrap_or_else(|| target_dir().join(name));
    let kernel = build(Variant::Pi5)?;
    let initrd = build_boot_image(image, programs, BOOT_PROFILE)?;
    std::fs::create_dir_all(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    for (from, to) in [(&kernel.image, KERNEL_NAME), (&initrd, INITRD_NAME)] {
        std::fs::copy(from, out.join(to))
            .map_err(|e| format!("{} -> {}: {e}", from.display(), out.join(to).display()))?;
    }
    let tryboot = tryboot_txt(watchdog, false, false) + &settings(with_overlay, hotplug, depth);
    for (path, bytes) in [
        (out.join(CMDLINE_NAME), CMDLINE.as_bytes().to_vec()),
        (out.join("tryboot.txt"), tryboot.into_bytes()),
    ] {
        std::fs::write(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    write_overlay(&out)?;
    println!("pi5: files in {}", out.display());
    println!(
        "pi5: copy {KERNEL_NAME}, {INITRD_NAME}, {CMDLINE_NAME}, tryboot.txt and overlays/{OVERLAY}.dtbo to the first partition of the card, then `reboot \"0 tryboot\"`"
    );
    Ok(())
}

/// `overlays/stafeto-fb.dtbo` under `out`.
fn write_overlay(out: &Path) -> Result<(), String> {
    let overlays = out.join("overlays");
    std::fs::create_dir_all(&overlays).map_err(|e| format!("{}: {e}", overlays.display()))?;
    let path = overlays.join(format!("{OVERLAY}.dtbo"));
    std::fs::write(&path, overlay()).map_err(|e| format!("{}: {e}", path.display()))
}

/// The files of the shell image with the console on the screen: the settings of the buffer,
/// added to the `tryboot.txt` already in `out`, and the overlay.
pub(super) fn add_screen(out: &Path) -> Result<(), String> {
    let path = out.join("tryboot.txt");
    let mut text =
        std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    text += &settings(true, false, 32);
    std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
    write_overlay(out)
}

/// Where the double's buffer lies: BAR 0 of `bochs-display`, as init's table puts it.
const QEMU_BUFFER: u64 = 0x1000_0000;

/// `blob` with `/chosen/framebuffer@10000000` of the picture `layout`, as the firmware of the
/// board describes its buffer.
pub(crate) fn with_framebuffer(
    blob: &[u8],
    layout: &Layout,
    short: bool,
) -> Result<Vec<u8>, String> {
    let fdt = Fdt::new(blob).map_err(|e| format!("pi5-fb: QEMU's tree: {e:?}"))?;
    // A `short` node names a `reg` one page shorter than the picture.
    let size =
        u64::from(layout.stride()) * u64::from(layout.height()) - if short { 0x1000 } else { 0 };
    let node = |b: Builder| {
        let [hi, lo] = [(QEMU_BUFFER >> 32) as u32, QEMU_BUFFER as u32];
        let format = format!("{}\0", layout.format().name());
        b.begin("framebuffer@10000000")
            .cells("reg", &[hi, lo, (size >> 32) as u32, size as u32])
            .cells("width", &[layout.width()])
            .cells("height", &[layout.height()])
            .cells("stride", &[layout.stride()])
            .prop("format", format.as_bytes())
            .end()
    };
    let mut builder = Some(Builder::new());
    let (mut depth, mut chosen, mut placed) = (0, false, false);
    fdt.walk(|event| {
        let mut b = builder
            .take()
            .expect("the builder comes back after each event");
        match event {
            Event::BeginNode { name, depth: at } => {
                depth = at;
                chosen |= at == 2 && name == "chosen";
                b = b.begin(name);
            }
            Event::Prop { name, value } => b = b.prop(name, value),
            Event::EndNode => {
                if depth == 2 && chosen {
                    b = node(b);
                    (chosen, placed) = (false, true);
                }
                depth -= 1;
                b = b.end();
            }
        }
        builder = Some(b);
    })
    .map_err(|e| format!("pi5-fb: QEMU's tree: {e:?}"))?;
    let builder = builder.expect("the walk left the builder");
    placed
        .then(|| builder.finish())
        .ok_or_else(|| "pi5-fb: QEMU's tree has no /chosen".into())
}

/// The colours of a screenshot of the picture of `fb_probe::paint` on a buffer of `layout`.
fn expected(layout: &Layout) -> Result<Vec<u8>, String> {
    let mut buf = vec![0; layout.size()];
    let mut cells = vec![Cell::BLANK; fb_probe::CELLS];
    if !fb_probe::paint(layout, &mut buf, &mut cells) {
        return Err("pi5-fb: the picture was not drawn on the host".into());
    }
    Ok(rgb_of(layout, &buf))
}

/// The colours a screenshot of the picture in `buf` shows.
pub(crate) fn rgb_of(layout: &Layout, buf: &[u8]) -> Vec<u8> {
    let bytes = layout.format().bytes() as usize;
    let mut rgb = Vec::new();
    for y in 0..layout.height() as usize {
        let line = &buf[y * layout.stride() as usize..];
        for pixel in line[..layout.width() as usize * bytes].chunks_exact(bytes) {
            match layout.format() {
                Format::R5g6b5 => {
                    let v = u16::from_le_bytes([pixel[0], pixel[1]]);
                    let (r, g, b) = (v >> 11, v >> 5 & 0x3f, v & 0x1f);
                    rgb.extend([(r << 3 | r >> 2) as u8, (g << 2 | g >> 4) as u8]);
                    rgb.push((b << 3 | b >> 2) as u8);
                }
                Format::X8r8g8b8 | Format::A8r8g8b8 => {
                    rgb.extend([pixel[2], pixel[1], pixel[0]]);
                }
                Format::X8b8g8r8 | Format::A8b8g8r8 => {
                    rgb.extend([pixel[0], pixel[1], pixel[2]]);
                }
            }
        }
    }
    rgb
}

/// How far the screenshot is from the picture: nothing, or the first pixel that differs.
fn differs(shot: &Ppm, layout: &Layout) -> Result<Option<String>, String> {
    let (width, height) = (layout.width() as usize, layout.height() as usize);
    if (shot.width, shot.height) != (width, height) {
        return Ok(Some(format!(
            "the screen is {}x{}",
            shot.width, shot.height
        )));
    }
    let want = expected(layout)?;
    let wrong = shot
        .rgb
        .chunks(3)
        .zip(want.chunks(3))
        .position(|(a, b)| a != b);
    Ok(wrong.map(|at| {
        format!(
            "pixel {},{} is {:?}, the picture has {:?}",
            at % width,
            at / width,
            &shot.rgb[at * 3..at * 3 + 3],
            &want[at * 3..at * 3 + 3]
        )
    }))
}

/// One boot of the double: init's report, the probe's verdict and lines, and the screenshot.
/// Returns how the screenshot differs from the picture.
fn boot(
    image: &str,
    programs: &'static [ImageProgram],
    layout: &Layout,
) -> Result<Option<String>, String> {
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image(
        Box::leak(image.to_owned().into_boxed_str()),
        programs,
        BOOT_PROFILE,
    )?;
    let dir = target_dir().join("pi5-fb");
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let tree = with_framebuffer(
        &crate::device_tree::dump(&dir.join("virt.dtb"))?,
        layout,
        false,
    )?;
    let dtb = dir.join("framebuffer.dtb");
    std::fs::write(&dtb, tree).map_err(|e| format!("{}: {e}", dtb.display()))?;
    let scratch = Scratch::new()?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(["-display", "none", "-serial", "stdio", "-monitor"]);
    cmd.arg(format!(
        "unix:{},server=on,wait=off",
        scratch.socket().display()
    ));
    cmd.args(["-device", "bochs-display,addr=05.0"]);
    cmd.arg("-dtb").arg(&dtb);
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let driven = (|| {
        let mut monitor = Monitor::connect(&scratch.socket(), std::time::Duration::from_secs(20))?;
        for line in [
            "fb-probe: framebuffer nodes: 1".to_owned(),
            "fb-probe: node framebuffer@10000000:".to_owned(),
            "fb-probe: memory 0x40000000".to_owned(),
        ] {
            run.expect(&line, BOOT_TIMEOUT)?;
        }
        run.expect("fb-probe: found 0x10000000 ", BOOT_TIMEOUT)?;
        run.expect(
            "fb-probe: control read 3 s later: 64 of 64 points as written",
            BOOT_TIMEOUT,
        )?;
        run.expect("fb-probe: painted", BOOT_TIMEOUT)?;
        monitor.screendump(&scratch.picture())
    })();
    run.stop();
    differs(&driven?, layout)
}

/// `cargo xtask pi5-fb [break]`.
pub fn qemu_double(args: &[String]) -> Result<(), String> {
    let layout = |width, height, stride, format| {
        Layout::new(width, height, stride, format).ok_or("pi5-fb: a layout of the double")
    };
    let padded = layout(1920, 1080, 3968, Format::R5g6b5)?;
    match args {
        [] => {}
        [mode] if mode == "break" => {
            return match boot("boot-pi5-fb-break.img", qemu_break(), &padded)? {
                Some(how) => {
                    println!(
                        "pi5-fb break: the stride from the width is seen on the screen: {how}"
                    );
                    Ok(())
                }
                None => Err("pi5-fb break: the planted fault went unseen".into()),
            };
        }
        _ => return Err("pi5-fb: usage: cargo xtask pi5-fb [break]".into()),
    }
    for (image, programs, layout) in [
        ("boot-pi5-fb-16.img", qemu_16(), padded),
        (
            "boot-pi5-fb-32.img",
            qemu_32(),
            layout(1920, 1080, 7680, Format::X8r8g8b8)?,
        ),
        (
            "boot-pi5-fb-720.img",
            qemu_720(),
            layout(1280, 720, 2560, Format::R5g6b5)?,
        ),
    ] {
        let what = format!(
            "{}x{} stride {} {}",
            layout.width(),
            layout.height(),
            layout.stride(),
            layout.format().name()
        );
        if let Some(how) = boot(image, programs, &layout)? {
            return Err(format!("pi5-fb, {what}: {how}"));
        }
        println!("pi5-fb: {what}: the screenshot equals the picture");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_overlay_turns_the_firmware_fb_off() {
        let blob = overlay();
        let mut seen = Vec::new();
        Fdt::new(&blob)
            .unwrap()
            .walk(|event| match event {
                Event::BeginNode { name, .. } => seen.push(name.to_owned()),
                Event::Prop { name, value } => {
                    seen.push(format!("{name}={}", String::from_utf8_lossy(value)));
                }
                Event::EndNode => {}
            })
            .unwrap();
        assert_eq!(
            seen,
            [
                "",
                "fragment@0",
                "target-path=/soc@107c000000/fb\0",
                "__overlay__",
                "status=disabled\0",
            ]
        );
    }

    #[test]
    fn tryboot_asks_for_the_buffer() {
        let lines = settings(true, false, 32);
        assert!(lines.contains("dtoverlay=stafeto-fb\n"));
        assert!(lines.contains("framebuffer_depth=32\n"));
        assert!(!lines.contains("hdmi_force_hotplug"));
        assert!(settings(true, true, 16).ends_with("hdmi_force_hotplug=1\n"));
        assert!(settings(true, true, 16).contains("framebuffer_depth=16\n"));
        assert_eq!(settings(false, false, 32), "");
    }

    #[test]
    fn the_images_hold_the_console_and_the_probe() {
        for list in [board_probe(), board_paint(), qemu_16(), qemu_break()] {
            assert_eq!(
                list.iter().map(|p| p.1).collect::<Vec<_>>(),
                ["init", "uart", "fb-probe"]
            );
        }
        assert_eq!(board_probe()[2].3, [""; 0]);
        assert_eq!(board_paint()[2].3, ["paint"]);
    }
}
