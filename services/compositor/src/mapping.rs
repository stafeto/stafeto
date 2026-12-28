// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The mappings of the windows' buffers. The service maps each buffer of an ATTACH with one
//! `mem_map` call from the mapper thread (`rt::mapper`), so a buffer takes one of the
//! kernel's mapping entries however many pages it has, and unmaps it the same way. This
//! module holds what the host tests reach: the budget of the entries, the status an ATTACH
//! gets for a refused mapping, and the choice of the order the mapper thread gets next.

use crate::{BUFFERS, MAX_WINDOWS};
use abi::Error;
use proto_gpu::BUFFER_BYTES;
use proto_wire::Status;

/// The pages the service maps or unmaps at most in one call of its step thread (the frame
/// buffer and the pool): a page costs the kernel about 200 ticks of a mapping and 80 of an
/// unmapping, and a step stays under 16 500 (xtask).
pub const CHUNK: usize = 32;
const PAGE: usize = 4096;

/// The bytes of the pool the service maps and clears for `mode`: its pages whole, so that the
/// last page of a screen that is no whole number of pages (800 by 600 is 468.75) is mapped and
/// cleared with the rest.
pub fn pool_bytes(mode: &proto_gpu::Mode) -> usize {
    mode.pages() as usize * PAGE
}

/// The pages the next step of the pool's mapping maps when `done` are mapped: a chunk, the
/// last one the pages that are left, 0 once the pool is whole.
pub fn pool_chunk(mode: &proto_gpu::Mode, done: usize) -> usize {
    CHUNK.min((pool_bytes(mode) / PAGE).saturating_sub(done))
}

/// The mapping entries the service itself holds: the frame buffer and the pool in pieces of
/// `CHUNK` pages (each at most the object of the largest mode, `BUFFER_BYTES`), the cursor's picture, the segments of the image and its stack, and a margin
/// of 11 (the message buffers of the three threads take at most 3 of it).
pub const OWN_MAPPINGS: usize =
    2 * (BUFFER_BYTES as usize / PAGE).div_ceil(CHUNK) + 1 + (3 + 1) + GUARDS + MARGIN;
/// The two guarded stacks of the service: each splits its segment in two more.
const GUARDS: usize = 2 * 2;
const MARGIN: usize = 7;

// A window's buffers take one entry each: all the windows with all their buffers and the
// service's own fit the kernel's table.
const _: () = assert!(MAX_WINDOWS * BUFFERS + OWN_MAPPINGS <= abi::MAX_MAPPINGS as usize);

/// The status of the ATTACH whose buffer the kernel refused to map: LIMIT_REACHED for the
/// table of the entries, NO_MEMORY for the tables it could not pay, INVALID for the rest.
pub fn attach_status(error: Error) -> Status {
    match error {
        #[cfg(not(feature = "break-compositor-status"))]
        Error::LimitReached => proto_gpu::LIMIT,
        Error::NoMemory => Status::Kernel(Error::NoMemory),
        _ => proto_comp::code(proto_comp::INVALID),
    }
}

/// A job that waits for the mapper thread: the place of the window, the level its client
/// works at, and whether it is a window that went (its buffers are to be unmapped) or the
/// ATTACH in progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wait {
    pub slot: usize,
    pub level: u8,
    pub dying: bool,
}

/// The order the mapper thread gets next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pick {
    /// Unmap a buffer of the dying window at the place.
    Unmap(usize),
    /// Map the next buffer of the ATTACH in progress.
    Attach,
}

/// The next order: none while the thread has one; the unmapping of a window that went before
/// the mapping for an ATTACH (the place and its entries come back first), the highest level
/// first among the windows that went, the lowest place among equals.
pub fn pick(busy: bool, waits: &[Wait]) -> Option<Pick> {
    if busy {
        return None;
    }
    let mut best: Option<Wait> = None;
    for w in waits.iter().filter(|w| w.dying) {
        if best.is_none_or(|b| w.level > b.level) {
            best = Some(*w);
        }
    }
    match best {
        Some(w) => Some(Pick::Unmap(w.slot)),
        None => waits.iter().any(|w| !w.dying).then_some(Pick::Attach),
    }
}

/// The level the thread works at while jobs wait: the highest one among them.
pub fn waiting_level(waits: &[Wait]) -> Option<u8> {
    waits.iter().map(|w| w.level).max()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wait(slot: usize, level: u8, dying: bool) -> Wait {
        Wait { slot, level, dying }
    }

    #[test]
    fn a_refused_mapping_has_its_own_status() {
        assert_eq!(attach_status(Error::LimitReached), proto_gpu::LIMIT);
        assert_eq!(
            attach_status(Error::NoMemory),
            Status::Kernel(Error::NoMemory)
        );
        let invalid = proto_comp::code(proto_comp::INVALID);
        for error in [Error::InvalidArgs, Error::AccessDenied, Error::WrongType] {
            assert_eq!(attach_status(error), invalid);
        }
    }

    /// The loop of `map_pool_chunk`: chunks until the pool is whole. Every mode ends, with the
    /// pages of the screen mapped and no chunk of 0 pages.
    #[test]
    fn the_pool_is_mapped_whole_at_every_mode_even_when_the_screen_is_no_whole_page() {
        use proto_gpu::Mode;
        for (w, h) in [
            (800, 600),
            (640, 400),
            (480, 480),
            (1024, 768),
            (1280, 800),
            (97, 111),
            (64, 64),
        ] {
            let mode = Mode::new(w, h);
            let (mut done, mut steps) = (0, 0);
            while done * PAGE < pool_bytes(&mode) {
                let pages = pool_chunk(&mode, done);
                assert!(pages > 0 && pages <= CHUNK, "{w}x{h} at {done}");
                done += pages;
                steps += 1;
                assert!(steps < 100, "{w}x{h} does not end");
            }
            assert_eq!(done as u64, mode.pages(), "{w}x{h}");
            assert!(pool_bytes(&mode) as u64 >= mode.bytes());
            assert!(pool_bytes(&mode) as u64 - mode.bytes() < PAGE as u64);
            assert_eq!(pool_chunk(&mode, done), 0);
        }
        // 800 by 600 is 1 920 000 bytes: 468.75 pages, mapped as 469.
        assert_eq!(pool_bytes(&Mode::new(800, 600)), 469 * PAGE);
        // The clearing of the pool in portions of CLEARED bytes ends at the whole pages too.
        let len = pool_bytes(&Mode::new(800, 600));
        let (mut at, mut portions) = (0, 0);
        while at < len {
            at += (16 * 1024).min(len - at);
            portions += 1;
        }
        assert_eq!((at, portions), (len, 118));
    }

    #[test]
    fn a_buffer_past_the_table_of_entries_is_refused_and_the_budget_has_no_spare() {
        // 16 windows of 3 buffers and the service's own take the 128 entries: the 49th buffer
        // would be the 129th, which the kernel refuses with LIMIT_REACHED (the window goes).
        assert_eq!(MAX_WINDOWS * BUFFERS, 48);
        assert!(MAX_WINDOWS * BUFFERS + 1 + OWN_MAPPINGS > abi::MAX_MAPPINGS as usize);
        assert_eq!(attach_status(Error::LimitReached), proto_gpu::LIMIT);
        // A table that cannot be paid for is NO_MEMORY.
        assert_eq!(
            attach_status(Error::NoMemory),
            Status::Kernel(Error::NoMemory)
        );
    }

    #[test]
    fn the_budget_holds_the_windows_and_the_service() {
        assert!(MAX_WINDOWS * BUFFERS + OWN_MAPPINGS <= abi::MAX_MAPPINGS as usize);
        // The frame buffer's 32 and the pool's 32 pieces of the largest mode (1000 pages of
        // the 1024 of an object; the default mode needs 8 and 8), the cursor, the image, the
        // margin: the table has no entry left over for a larger object.
        assert_eq!(OWN_MAPPINGS, 32 + 32 + 1 + 4 + GUARDS + MARGIN);
        assert_eq!(
            MAX_WINDOWS * BUFFERS + OWN_MAPPINGS,
            abi::MAX_MAPPINGS as usize
        );
    }

    #[test]
    fn a_busy_thread_gets_no_order() {
        assert_eq!(pick(true, &[wait(0, 5, true), wait(1, 5, false)]), None);
        assert_eq!(pick(false, &[]), None);
    }

    #[test]
    fn a_window_that_went_comes_before_the_attach() {
        let waits = [wait(2, 9, false), wait(5, 3, true)];
        assert_eq!(pick(false, &waits), Some(Pick::Unmap(5)));
        assert_eq!(pick(false, &waits[..1]), Some(Pick::Attach));
    }

    #[test]
    fn the_highest_dying_level_goes_first_and_the_lowest_place_among_equals() {
        let waits = [wait(4, 3, true), wait(1, 7, true), wait(2, 7, true)];
        assert_eq!(pick(false, &waits), Some(Pick::Unmap(1)));
    }

    #[test]
    fn the_level_is_the_highest_waiting_one() {
        assert_eq!(waiting_level(&[]), None);
        let waits = [wait(0, 4, true), wait(1, 20, false), wait(2, 9, true)];
        assert_eq!(waiting_level(&waits), Some(20));
    }
}
