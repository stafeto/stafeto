// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use crate::log::{Records, record, text};
use crate::output::{LOG_RING, TX_RING};
use abi::{LOG_KERNEL_KIND, LOG_TEXT_KIND, LogBatch};
use trace::mirror::{Page, Source, TEXT};

/// Preserve the timestamp of the record that completes each line.
pub fn timed_text(
    records: &Records,
    batch: LogBatch,
    lines: &mut console_line::Lines,
    mut put: impl FnMut(&[u8], u64),
) {
    if batch.lost > 0 || batch.count == 0 {
        text(records, LogBatch { count: 0, ..batch }, lines, |bytes| {
            put(bytes, 0)
        });
    }
    for bytes in records.iter().take(batch.count as usize) {
        match record(bytes) {
            Ok(r) if r.kind == LOG_TEXT_KIND => lines.record(r.text, &mut |part| put(part, r.time)),
            Ok(r) if r.kind == LOG_KERNEL_KIND => put(r.text, r.time),
            _ => {}
        }
    }
}

/// Side data for the two private queues. The shared object contains only
/// records that have reached the merged output, never terminal bytes.
pub struct Capture {
    page: Option<&'static Page>,
    pub(crate) log: [u64; LOG_RING],
    pub(crate) client: [u64; TX_RING],
    pending: [u8; TEXT],
    len: usize,
    kernel: bool,
    ticks: u64,
}

impl Capture {
    pub const EMPTY: Self = Self {
        page: None,
        log: [0; LOG_RING],
        client: [0; TX_RING],
        pending: [0; TEXT],
        len: 0,
        kernel: false,
        ticks: 0,
    };

    pub fn attach(&mut self, page: &'static Page, instance: u32) {
        page.start(instance);
        self.page = Some(page);
    }

    pub(crate) fn byte(&mut self, b: u8, kernel: bool, raw: bool, ticks: u64) {
        if raw && !cfg!(feature = "break-mirror-terminal") {
            self.flush();
            if let Some(page) = self.page {
                page.skip(1);
            }
            return;
        }
        if self.kernel != kernel {
            self.flush();
        }
        self.kernel = kernel;
        self.ticks = ticks;
        self.pending[self.len] = b;
        self.len += 1;
        if self.len == TEXT || b == b'\n' {
            self.flush();
        }
    }

    /// Text the kernel wrote on its port before the driver began, to the mirror
    /// only (the port has it): the bytes of a record at the time it was written,
    /// joined with those of the next records until the line ends, as the bytes
    /// of the queues are. `end` closes a line that has none.
    /// A run of bytes is copied at once: a step of the boot log holds some 800 bytes, and a
    /// call of `byte` for each would take the step past the limit of a service step.
    pub fn boot_text(&mut self, mut text: &[u8], ticks: u64) {
        if !self.kernel {
            self.flush();
            self.kernel = true;
        }
        self.ticks = ticks;
        while !text.is_empty() {
            let part = &text[..text.len().min(TEXT - self.len)];
            let (n, ended) = match part.iter().position(|&b| b == b'\n') {
                Some(at) => (at + 1, true),
                None => (part.len(), false),
            };
            self.pending[self.len..self.len + n].copy_from_slice(&text[..n]);
            self.len += n;
            text = &text[n..];
            if ended || self.len == TEXT {
                self.flush();
            }
        }
    }

    pub fn boot_end(&mut self) {
        self.flush();
    }

    pub(crate) fn flush(&mut self) {
        if self.len != 0
            && let Some(page) = self.page
        {
            page.publish(
                if self.kernel {
                    Source::Kernel
                } else {
                    Source::Service
                },
                self.ticks,
                &self.pending[..self.len],
            );
        }
        self.len = 0;
    }
}

pub fn now() -> u64 {
    #[cfg(target_os = "none")]
    {
        rt::time::now_relaxed()
    }
    #[cfg(not(target_os = "none"))]
    {
        42
    }
}

#[test]
fn terminal_replay_stays_private() {
    use crate::output::Output;
    use trace::mirror::{Anchor, Reader};
    let mut out = Output::new();
    // SAFETY: zero initialises each atomic integer in the page.
    let page = Box::leak(Box::new(unsafe { core::mem::zeroed::<Page>() }));
    let capture = Box::leak(Box::new(Capture::EMPTY));
    capture.attach(page, 0);
    out.mirror = Some(capture);
    out.put_raw(b"private");
    while out.next_byte().is_some() {}
    out.put_log_at(b"kernel\n", 19);
    while out.next_byte().is_some() {}
    out.put(b"service\n");
    while out.next_byte().is_some() {}
    let mut reader = Reader::default();
    let mut seen = Vec::new();
    let anchor = Anchor {
        unix_ms: 1_800_000_000_000,
        ticks: 0,
        hz: 1000,
    };
    reader.poll(page, &anchor, |ms, source, bytes| {
        seen.push((ms - anchor.unix_ms, source, bytes.to_vec()));
        true
    });
    assert_eq!(
        seen,
        [
            (19, Source::Kernel, b"kernel\n".to_vec()),
            (42, Source::Service, b"service\n".to_vec())
        ]
    );
    assert_eq!(page.terminal(), 7);
}

/// The boot log gives its text in pieces of a record: the pieces of a line are joined, a line
/// past the room of a mirror record is cut at it, and the last line goes without its newline.
#[test]
fn boot_text_joins_the_pieces_of_a_line() {
    use trace::mirror::{Anchor, Reader, TEXT};
    // SAFETY: zero initialises each atomic integer in the page.
    let page = Box::leak(Box::new(unsafe { core::mem::zeroed::<Page>() }));
    let capture = Box::leak(Box::new(Capture::EMPTY));
    capture.attach(page, 0);
    capture.boot_text(b"one\ntw", 1);
    capture.boot_text(b"o\n", 2);
    capture.boot_text(&[b'x'; TEXT + 1], 3);
    capture.boot_text(b"\nlast", 4);
    capture.boot_end();
    let mut reader = Reader::default();
    let mut seen = Vec::new();
    let anchor = Anchor {
        unix_ms: 1_800_000_000_000,
        ticks: 0,
        hz: 1000,
    };
    reader.poll(page, &anchor, |_, _, bytes| {
        seen.push(bytes.to_vec());
        true
    });
    assert_eq!(
        seen,
        [
            b"one\n".to_vec(),
            b"two\n".to_vec(),
            vec![b'x'; TEXT],
            b"x\n".to_vec(),
            b"last".to_vec()
        ]
    );
}
