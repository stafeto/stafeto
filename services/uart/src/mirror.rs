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
    pub fn boot_text(&mut self, text: &[u8], ticks: u64) {
        for &b in text {
            self.byte(b, true, false, ticks);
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
