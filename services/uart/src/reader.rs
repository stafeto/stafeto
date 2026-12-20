// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Independent log view for a trusted reader pinned to one CPU.
//! The downstream consumer receives text only. It never holds KSTATS.

use crate::log::{Records, Sources, record};
use abi::{LOG_BATCH, LOG_KERNEL_KIND, LOG_RECORD, LOG_TEXT_KIND, LogBatch};
use console_line::Lines;

pub struct Reader {
    sources: Sources,
    pieces: Lines,
    pub lost: u64,
    pub malformed: u64,
    pub refused: u64,
}

impl Default for Reader {
    fn default() -> Self {
        Self {
            sources: Sources::new(),
            pieces: Lines::new(),
            lost: 0,
            malformed: 0,
            refused: 0,
        }
    }
}

pub struct Anchor {
    pub ticks: u64,
    pub unix_ms: u64,
    pub hz: u64,
}

impl Anchor {
    fn timestamp(&self, tick: u64) -> Option<u64> {
        let delta = (i128::from(tick) - i128::from(self.ticks)) * 1000;
        let ms = i128::from(self.unix_ms) + delta.checked_div(i128::from(self.hz))?;
        u64::try_from(ms).ok()
    }
}

impl Reader {
    /// One merged batch. Include early records already shown by the kernel.
    /// A multipart line takes the timestamp of its final piece.
    pub fn poll(
        &mut self,
        anchor: &Anchor,
        mut peek: impl FnMut(usize, u64, &mut Records) -> Option<(LogBatch, u64)>,
        mut offer: impl FnMut(u64, &[u8]) -> bool,
    ) -> bool {
        if anchor.hz == 0 || anchor.unix_ms < 1_577_836_800_000 {
            return false;
        }
        let mut records = [[0; LOG_RECORD]; LOG_BATCH];
        let batch = self.sources.batch(
            &mut |cpu, cursor, out| {
                let (batch, next) = peek(cpu, (*cursor).max(1), out)?;
                *cursor = next;
                Some(batch)
            },
            &mut records,
        );
        self.lost = self.lost.saturating_add(batch.lost);
        let mut emit = |ms, bytes: &[u8]| {
            if !offer(ms, bytes) {
                self.refused = self.refused.saturating_add(1);
            }
        };
        for raw in records.iter().take(batch.count as usize) {
            let Ok(r) = record(raw) else {
                self.malformed = self.malformed.saturating_add(1);
                continue;
            };
            let Some(ms) = anchor.timestamp(r.time) else {
                self.malformed = self.malformed.saturating_add(1);
                continue;
            };
            match r.kind {
                LOG_KERNEL_KIND => emit(ms, r.text),
                LOG_TEXT_KIND => self.pieces.record(r.text, &mut |b| emit(ms, b)),
                _ => {}
            }
        }
        if batch.count == 0 && batch.lost == 0 {
            self.pieces.quiet(&mut |b| emit(anchor.unix_ms, b));
        }
        batch.left != 0
    }

    #[cfg(target_os = "none")]
    pub fn read(
        &mut self,
        resource: &rt::Handle<rt::handle::Resource>,
        anchor: &Anchor,
        offer: impl FnMut(u64, &[u8]) -> bool,
    ) -> bool {
        self.poll(
            anchor,
            |cpu, cursor, out| {
                if cpu == 0 {
                    rt::sys::log_peek(resource, cursor, out).ok()
                } else {
                    rt::sys::log_peek_other(resource, cpu as u64, cursor, out).ok()
                }
            },
            offer,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independent_cursors_include_early_output_and_count_loss() {
        let mut reader = Reader::default();
        let clock = Anchor {
            ticks: 500,
            unix_ms: 1_800_000_000_000,
            hz: 1000,
        };
        let mut seen = Vec::new();
        let mut peek = |cpu: usize, cursor: u64, out: &mut Records| {
            if cpu >= 2 {
                return None;
            }
            assert_ne!(cursor, 0);
            let first = cursor == 1;
            if first {
                let r = &mut out[0];
                r[..8].copy_from_slice(&(400u64 - 100 * cpu as u64).to_le_bytes());
                r[abi::LOG_KIND_AT] = if cpu == 0 {
                    LOG_TEXT_KIND
                } else {
                    LOG_KERNEL_KIND
                };
                r[abi::LOG_SHOWN_AT] = 1;
                r[abi::LOG_LEN_AT] = 2;
                r[abi::LOG_TEXT_AT..][..2].copy_from_slice(&[b'a' + cpu as u8, b'\n']);
            }
            Some((
                LogBatch {
                    count: u64::from(first),
                    lost: if first { 3 } else { 0 },
                    left: 0,
                },
                5,
            ))
        };
        for _ in 0..2 {
            reader.poll(&clock, &mut peek, |t, line| {
                seen.push((t, line.to_vec()));
                false
            });
        }
        assert_eq!(
            seen,
            [
                (clock.unix_ms - 200, b"b\n".to_vec()),
                (clock.unix_ms - 100, b"a\n".to_vec())
            ]
        );
        assert_eq!((reader.lost, reader.refused), (6, 2));
    }
}
