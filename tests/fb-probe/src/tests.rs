// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use textscreen::{Cell, Format, Layout};

use super::{BARS, CELLS, clear, paint, samples};

extern crate std;
use std::vec;

fn pixel(layout: &Layout, buf: &[u8], x: u32, y: u32) -> u32 {
    let bytes = layout.format().bytes() as usize;
    let at = y as usize * layout.stride() as usize + x as usize * bytes;
    let mut word = [0; 4];
    word[..bytes].copy_from_slice(&buf[at..at + bytes]);
    u32::from_le_bytes(word)
}

#[test]
fn the_picture_has_bars_a_frame_and_text_within_the_stride() {
    for (width, height, stride, format) in [
        (1920, 1080, 3968, Format::R5g6b5),
        (1280, 720, 5120, Format::A8b8g8r8),
        (64, 96, 256, Format::X8r8g8b8),
    ] {
        let layout = Layout::new(width, height, stride, format).unwrap();
        let mut buf = vec![0x5a; layout.size()];
        let mut cells = vec![Cell::BLANK; CELLS];
        assert!(paint(&layout, &mut buf, &mut cells));
        let white = format.pixel(0x00ff_ffff);
        for (x, y) in [
            (0, 0),
            (width - 1, 0),
            (0, height - 1),
            (width - 1, height - 1),
        ] {
            assert_eq!(pixel(&layout, &buf, x, y), white, "corner {x},{y}");
        }
        for (i, &rgb) in BARS.iter().enumerate() {
            let x = width * i as u32 / 8 + width / 16;
            assert_eq!(pixel(&layout, &buf, x, 1), format.pixel(rgb), "bar {i}");
        }
        // The bytes past the width of a line are nobody's.
        let past = (width * format.bytes()) as usize;
        for line in buf.chunks(stride as usize) {
            assert!(
                line.get(past..)
                    .is_none_or(|p| p.iter().all(|&b| b == 0x5a))
            );
        }
        clear(&layout, &mut buf, 2, 0);
        assert_eq!(pixel(&layout, &buf, 0, 1), format.pixel(0));
        assert_eq!(pixel(&layout, &buf, 0, 2), white);
    }
}

#[test]
fn a_buffer_shorter_than_the_picture_is_left_alone() {
    let layout = Layout::new(640, 480, 1280, Format::R5g6b5).unwrap();
    let mut buf = vec![0; layout.size() - 1];
    let mut cells = vec![Cell::BLANK; CELLS];
    assert!(!paint(&layout, &mut buf, &mut cells));
    assert!(buf.iter().all(|&b| b == 0));
}

#[test]
fn the_samples_are_points_of_the_picture() {
    for (width, height, stride, format) in [
        (1920, 1080, 7680, Format::A8r8g8b8),
        (1920, 1080, 3968, Format::R5g6b5),
        (640, 480, 2560, Format::X8b8g8r8),
    ] {
        let layout = Layout::new(width, height, stride, format).unwrap();
        let mut buf = vec![0; layout.size()];
        let mut cells = vec![Cell::BLANK; CELLS];
        assert!(paint(&layout, &mut buf, &mut cells));
        for (x, y, rgb) in samples(&layout) {
            assert_eq!(pixel(&layout, &buf, x, y), format.pixel(rgb), "{x},{y}");
        }
    }
}
