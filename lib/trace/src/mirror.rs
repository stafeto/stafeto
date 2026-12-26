// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Single-writer console mirror. Readers never write a cursor into the mapping.

use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

pub const AT: usize = 0x18_0000_0000;
/// The object init makes for the mirror: 128 KiB, 256 records of 504 bytes and a header. The boot
/// of an instance on EC2 prints about 105 records before the reporter starts to read (measured on
/// the instance of 22 December: 41 of them fell off a ring of 64); 256 hold it with room, and the
/// reader starts before it asks for the user data (services/cwrelay/main.c).
pub const SIZE: u64 = 131072;
pub const TEXT: usize = 480;
/// The records the ring holds. The feature `break-small-ring` is the old size of 64, which the
/// guest test `net-cwrelay` must catch.
const SLOTS: u64 = if cfg!(feature = "break-small-ring") {
    64
} else {
    256
};
const VERSION: u64 = 1;

#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Kernel = 1,
    Service = 2,
}

#[repr(C)]
struct Slot {
    sequence: AtomicU64,
    ticks: AtomicU64,
    meta: AtomicU64,
    words: [AtomicU64; TEXT / 8],
}

#[repr(C)]
pub struct Page {
    version: AtomicU64,
    generation: AtomicU64,
    head: AtomicU64,
    bytes: AtomicU64,
    terminal: AtomicU64,
    slots: [Slot; SLOTS as usize],
}
const _: () = assert!(size_of::<Page>() <= SIZE as usize);

impl Page {
    /// # Safety
    /// Init must have mapped the console object here for this process's lifetime.
    pub unsafe fn mapped() -> &'static Self {
        unsafe { &*(AT as *const Self) }
    }

    /// Called once per UART instance. Zero marks the transition.
    pub fn start(&self, instance: u32) {
        self.generation.store(0, SeqCst);
        self.version.store(VERSION, SeqCst);
        self.head.store(0, SeqCst);
        self.bytes.store(0, SeqCst);
        self.terminal.store(0, SeqCst);
        self.generation.store(u64::from(instance) + 1, SeqCst);
    }

    pub fn skip(&self, count: usize) {
        self.terminal
            .store(self.terminal().saturating_add(count as u64), SeqCst);
    }

    pub fn terminal(&self) -> u64 {
        self.terminal.load(SeqCst)
    }

    pub fn publish(&self, source: Source, ticks: u64, line: &[u8]) {
        if line.is_empty() || line.len() > TEXT {
            return;
        }
        let head = self.head.load(SeqCst);
        let Some(next) = head.checked_add(1) else {
            return;
        };
        let slot = &self.slots[(head % SLOTS) as usize];
        // Invalidate before overwriting, including the window before head advances.
        slot.sequence.store(0, SeqCst);
        slot.ticks.store(ticks, SeqCst);
        slot.meta
            .store((source as u64) << 32 | line.len() as u64, SeqCst);
        for (word, chunk) in slot.words.iter().zip(line.chunks(8)) {
            let mut buf = [0; 8];
            buf[..chunk.len()].copy_from_slice(chunk);
            word.store(u64::from_le_bytes(buf), SeqCst);
        }
        slot.sequence.store(next, SeqCst);
        self.bytes.store(
            self.bytes.load(SeqCst).saturating_add(line.len() as u64),
            SeqCst,
        );
        self.head.store(next, SeqCst);
    }
}

pub struct Anchor {
    pub ticks: u64,
    pub unix_ms: u64,
    pub hz: u64,
}

impl Anchor {
    fn timestamp(&self, ticks: u64) -> Option<u64> {
        let delta = (i128::from(ticks) - i128::from(self.ticks)) * 1000;
        (i128::from(self.unix_ms) + delta.checked_div(i128::from(self.hz))?)
            .try_into()
            .ok()
    }
}

#[derive(Default)]
pub struct Reader {
    generation: u64,
    cursor: u64,
    pub lost: u64,
    pub malformed: u64,
    pub refused: u64,
    /// The generation whose terminal bytes `terminal_now` counts, that count, and the sum of
    /// the generations before it.
    terminal_generation: u64,
    terminal_now: u64,
    terminal_before: u64,
}

impl Reader {
    /// The bytes of terminal output counted since the reader began. The page counts from 0
    /// again after a restart of the console driver; this sum never falls.
    pub fn terminal(&mut self, page: &Page) -> u64 {
        let generation = page.generation.load(SeqCst);
        let bytes = page.terminal();
        if generation != 0
            && page.version.load(SeqCst) == VERSION
            && generation == page.generation.load(SeqCst)
        {
            if self.terminal_generation != generation {
                self.terminal_before = self.terminal_before.saturating_add(self.terminal_now);
                self.terminal_now = 0;
                self.terminal_generation = generation;
            }
            // A restart under way empties the count before it names the new generation.
            self.terminal_now = self.terminal_now.max(bytes);
        }
        self.terminal_before.saturating_add(self.terminal_now)
    }

    /// Poll at most one ring. The callback receives a private copy and Unix milliseconds.
    pub fn poll(
        &mut self,
        page: &Page,
        anchor: &Anchor,
        offer: impl FnMut(u64, Source, &[u8]) -> bool,
    ) {
        self.read(page, anchor, offer, || {});
    }

    fn read(
        &mut self,
        page: &Page,
        anchor: &Anchor,
        mut offer: impl FnMut(u64, Source, &[u8]) -> bool,
        mut copied: impl FnMut(),
    ) {
        let generation = page.generation.load(SeqCst);
        if generation == 0
            || page.version.load(SeqCst) != VERSION
            || anchor.hz == 0
            || anchor.unix_ms < 1_577_836_800_000
        {
            return;
        }
        let head = page.head.load(SeqCst);
        if generation != page.generation.load(SeqCst) {
            return;
        }
        if self.generation != generation {
            if self.generation != 0
                && !offer(
                    anchor.unix_ms,
                    Source::Service,
                    b"console output interrupted",
                )
            {
                self.refused = self.refused.saturating_add(1);
            }
            self.generation = generation;
            self.cursor = 0;
        }
        let oldest = head.saturating_sub(SLOTS);
        self.lost = self.lost.saturating_add(oldest.saturating_sub(self.cursor));
        self.cursor = self.cursor.max(oldest);
        while self.cursor < head {
            let slot = &page.slots[(self.cursor % SLOTS) as usize];
            self.cursor += 1;
            let before = page.bytes.load(SeqCst);
            let seq = slot.sequence.load(SeqCst);
            let ticks = slot.ticks.load(SeqCst);
            let meta = slot.meta.load(SeqCst);
            let mut line = [0; TEXT];
            for (chunk, word) in line.as_chunks_mut::<8>().0.iter_mut().zip(&slot.words) {
                chunk.copy_from_slice(&word.load(SeqCst).to_le_bytes());
            }
            copied();
            if seq != self.cursor
                || slot.sequence.load(SeqCst) != seq
                || page.bytes.load(SeqCst) < before
                || page.generation.load(SeqCst) != generation
            {
                self.lost = self.lost.saturating_add(1);
                continue;
            }
            let len = meta as u32 as usize;
            let source = match meta >> 32 {
                1 => Some(Source::Kernel),
                2 => Some(Source::Service),
                _ => None,
            };
            if let (Some(ms), Some(source), Some(bytes)) =
                (anchor.timestamp(ticks), source, line.get(..len))
                && len > 0
            {
                if !offer(ms, source, bytes) {
                    self.refused = self.refused.saturating_add(1);
                }
            } else {
                self.malformed = self.malformed.saturating_add(1);
            }
        }
    }
}

#[test]
fn overwrite_and_restart() {
    // SAFETY: Page contains only atomic integers.
    let page: Page = unsafe { core::mem::zeroed() };
    let mut reader = Reader::default();
    let clock = Anchor {
        ticks: 200,
        unix_ms: 1_800_000_000_000,
        hz: 1000,
    };
    page.start(0);
    page.publish(Source::Kernel, 100, b"old");
    reader.read(
        &page,
        &clock,
        |_, _, _| panic!("overwritten"),
        || {
            for _ in 0..SLOTS {
                page.publish(Source::Service, 201, b"new");
            }
        },
    );
    assert_eq!(reader.lost, 1);
    reader.poll(&page, &clock, |ms, source, text| {
        assert_eq!(
            (ms, source, text),
            (clock.unix_ms + 1, Source::Service, b"new".as_slice())
        );
        false
    });
    assert_eq!(reader.refused, SLOTS);
    page.start(1);
    page.publish(Source::Kernel, 100, b"reset");
    let mut n = 0;
    reader.poll(&page, &clock, |ms, _, text| {
        if n == 0 {
            assert_eq!(text, b"console output interrupted");
        } else {
            assert_eq!(text, b"reset");
            assert_eq!(ms, clock.unix_ms - 100);
        }
        n += 1;
        true
    });
    assert_eq!(n, 2);
}

#[test]
fn terminal_bytes_add_up_over_restarts_of_the_console_driver() {
    // SAFETY: Page contains only atomic integers.
    let page: Page = unsafe { core::mem::zeroed() };
    let mut reader = Reader::default();
    assert_eq!(reader.terminal(&page), 0);
    page.start(0);
    page.skip(7);
    assert_eq!(reader.terminal(&page), 7);
    page.skip(3);
    assert_eq!(reader.terminal(&page), 10);
    page.start(1);
    assert_eq!(reader.terminal(&page), 10);
    page.skip(4);
    assert_eq!(reader.terminal(&page), 14);
}
