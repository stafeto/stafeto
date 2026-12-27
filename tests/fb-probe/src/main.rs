// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of the frame buffer of a Raspberry Pi 5 (stafeto#1620, step 1). Init reads the
//! device tree and prints what it says of the buffer (`init::framebuffer`); this program gets
//! the window `fb` over the buffer and, at the end of its arguments, the address and the sizes
//! (`textscreen::handoff`). It prints the verdict:
//!
//! - `fb-probe: found BASE WxH stride S format F`;
//! - `fb-probe: none (reason)`.
//!
//! With the feature `paint` it then times a fill and a read, draws the picture of the library
//! and reads back 64 words of it. It writes pixels alone and reads no register of the display.
//! A line stands on the console before each access that may stop the machine.

#![no_std]
#![no_main]

use rt::handle::{Memory, Resource};
use rt::{Handle, sys, time};
use textscreen::Layout;
use textscreen::handoff::{HANDOFF_LEN, Handoff};

rt::entry!(main);

/// The pause after a line, so that the console has sent it before the next access.
const SETTLE_MS: u64 = 100;
/// The wait at the start, for the services that start with the probe to say what they have to.
const START_MS: u64 = 1500;
/// The codes of a start that failed: no start data, REGISTER.
const NO_START_DATA: u64 = 1;
const NOT_REGISTERED: u64 = 2;

fn pause(ms: u64) {
    let until = time::now() + time::frequency() / 1000 * ms;
    while time::now() < until {
        core::hint::spin_loop();
    }
}

fn main(_: u64) -> u64 {
    let Ok(mut s) = rt::startup() else {
        return NO_START_DATA;
    };
    if let Ok(console) = s.take::<Resource>("console") {
        rt::console::set(console);
    }
    let Ok(channel) = sys::channel_create(1) else {
        return NOT_REGISTERED;
    };
    let Ok(mut got) = rt::service::register(&s.parent, &channel) else {
        return NOT_REGISTERED;
    };
    let window = s
        .take::<Memory>("fb")
        .ok()
        .or_else(|| got.take::<Memory>("fb").ok());
    let handoff = proto_init::ServiceArgs::read(s.args())
        .ok()
        .and_then(|args| {
            args.own
                .len()
                .checked_sub(HANDOFF_LEN)
                .map(|at| &args.own[at..])
        })
        .and_then(Handoff::from_bytes);
    pause(START_MS);
    match handoff {
        Some(Handoff::Buffer { base, layout }) => {
            rt::println!(
                "fb-probe: found {base:#x} {}x{} stride {} format {}",
                layout.width(),
                layout.height(),
                layout.stride(),
                layout.format().name()
            );
            pause(SETTLE_MS);
            found(&s.process, window, &layout);
        }
        Some(Handoff::None(why)) => rt::println!("fb-probe: none ({why})"),
        None => rt::println!("fb-probe: none (init told nothing)"),
    }
    0
}

#[cfg(not(feature = "paint"))]
fn found(_: &Handle<rt::handle::Process>, window: Option<Handle<Memory>>, _: &Layout) {
    rt::println!("fb-probe: window {}", window.is_some());
}

#[cfg(feature = "paint")]
fn found(process: &Handle<rt::handle::Process>, window: Option<Handle<Memory>>, layout: &Layout) {
    paint::run(process, window, layout);
}

#[cfg(feature = "paint")]
mod paint {
    use super::*;
    use abi::Access;
    use core::cell::UnsafeCell;
    use fb_probe::{CELLS, clear, paint};
    use textscreen::{Cell, Screen};

    /// Where the program maps the buffer.
    const AT: usize = 0x10_0000_0000;
    /// The bytes of the timed read.
    const READ: usize = 64 * 1024;
    const PAGE: u64 = 4096;
    /// The words of the control read.
    const WORDS: usize = 64;

    struct Cells(UnsafeCell<[Cell; CELLS]>);
    // SAFETY: the program has one thread.
    unsafe impl Sync for Cells {}
    static CELL_ROOM: Cells = Cells(UnsafeCell::new([Cell::BLANK; CELLS]));

    fn micros(since: u64) -> u64 {
        (time::now() - since) * 1_000_000 / time::frequency()
    }

    pub fn run(
        process: &Handle<rt::handle::Process>,
        window: Option<Handle<Memory>>,
        layout: &Layout,
    ) {
        let Some(window) = window else {
            rt::println!("fb-probe: no window over the buffer");
            return;
        };
        let size = (layout.size() as u64).next_multiple_of(PAGE);
        if sys::mem_map(process, &window, 0, size, AT, Access::ReadWrite).is_err() {
            rt::println!("fb-probe: the window does not map");
            return;
        }
        // SAFETY: the window is mapped read and write at AT, `size` bytes, to the end of the
        // program, and nothing else of the program uses it.
        let buf = unsafe { core::slice::from_raw_parts_mut(AT as *mut u8, layout.size()) };
        // SAFETY: the one thread takes the room once.
        let cells = unsafe { &mut *CELL_ROOM.0.get() };
        rt::println!("fb-probe: writing to the buffer");
        pause(SETTLE_MS);

        let start = time::now();
        clear(layout, buf, layout.height(), 0x0010_2030);
        let fill = micros(start);
        let line = layout.font().height as u32;
        let start = time::now();
        clear(layout, buf, line, 0x0030_2010);
        let fill_line = micros(start);
        let glyphs = glyph_line(layout, buf, cells);
        rt::println!("fb-probe: reading {READ} bytes of the buffer");
        pause(SETTLE_MS);
        let read = &buf[..READ.min(buf.len())];
        let start = time::now();
        let mut sum = 0u64;
        for word in read.as_chunks::<8>().0 {
            // SAFETY: eight bytes within the mapping, at an address that is a multiple of 8.
            sum ^= unsafe { core::ptr::read_volatile(word.as_ptr().cast::<u64>()) };
        }
        let read_us = micros(start);
        rt::println!("fb-probe: fill {fill} us, text line {fill_line} us");
        rt::println!(
            "fb-probe: text line of glyphs {glyphs} us, read {} bytes {read_us} us, sum {sum:#x}",
            read.len()
        );

        if !paint(layout, buf, cells) {
            rt::println!("fb-probe: the picture was not drawn");
            return;
        }
        // Words spread over the picture, read as written and compared with their second read.
        let step = (layout.size() / WORDS) & !3;
        let word = |i: usize| {
            // SAFETY: four bytes within the mapping, at a multiple of 4.
            unsafe { core::ptr::read_volatile((AT + i * step) as *const u32) }
        };
        let mut first = [0; WORDS];
        for (i, out) in first.iter_mut().enumerate() {
            *out = word(i);
        }
        pause(SETTLE_MS);
        let same = (0..WORDS).filter(|&i| word(i) == first[i]).count();
        rt::println!("fb-probe: control read {same} of {WORDS} words the same");
        rt::println!("fb-probe: painted");
    }

    /// The time of one line of text drawn glyph by glyph over the whole width.
    fn glyph_line(layout: &Layout, buf: &mut [u8], cells: &mut [Cell]) -> u64 {
        let height = layout.font().height as u32;
        let cols = (layout.width() as usize / layout.font().width).min(80);
        let (Some(inner), Some(mut screen)) = (
            Layout::new(
                layout.width(),
                height.max(64),
                layout.stride(),
                layout.format(),
            ),
            Screen::new(cols, 1, cells),
        ) else {
            return 0;
        };
        let bytes = [b'W'; 80];
        screen.feed(&bytes[..cols], usize::MAX, &mut |_| {});
        let start = time::now();
        screen.draw(&inner, buf, usize::MAX);
        micros(start)
    }
}
