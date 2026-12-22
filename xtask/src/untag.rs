// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The console's output as the kernel itself writes it (before the console's
//! driver runs and after it ends): a line longer than one record of the
//! kernel log comes in tagged pieces (lib/console-line) that other writers'
//! text can lie between. `Untag` puts each such line back whole where its
//! last piece stands.
//!
//! The kernel strips the header of a piece when it writes a record to its
//! own port (console_line::strip), so no piece should come on the wire from
//! it; `pieces` counts those that did, and a probe fails on one. The decoder
//! rewrites any bytes that look like a piece, among them those of a client's
//! stdout (a mark byte, three bytes of 0x40 to 0x7F and a length that
//! fits); the probes do not print such bytes, so that is acceptable.

use console_line::{FIRST, HEADER, LAST, MORE};

/// A decoder of the tagged pieces in a stream of bytes, fed as it comes.
#[derive(Default)]
pub struct Untag {
    /// The bytes of a piece the last feed ended in the middle of.
    held: Vec<u8>,
    /// The lines whose last piece did not come yet, by identifier.
    open: Vec<(u32, Vec<u8>)>,
    /// The pieces taken so far.
    count: usize,
    /// The pieces that came with no first piece before them: the identifier and the text.
    lost_start: Vec<(u32, Vec<u8>)>,
    /// What `finish` found wrong with the stream, one line each (`report`).
    report: Vec<String>,
}

impl Untag {
    /// The pieces of tagged lines the stream held.
    pub fn pieces(&self) -> usize {
        self.count
    }

    /// The bytes of `bytes` as the console shows them: text that is not a
    /// piece as it is, a line of pieces whole at its last piece.
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut input = std::mem::take(&mut self.held);
        input.extend_from_slice(bytes);
        let mut out = Vec::with_capacity(input.len());
        let mut i = 0;
        while i < input.len() {
            let rest = &input[i..];
            if rest[0] != FIRST && rest[0] != MORE && rest[0] != LAST {
                out.push(rest[0]);
                i += 1;
                continue;
            }
            match console_line::header(rest) {
                Some((mark, id, len)) => {
                    if rest.len() < HEADER + len {
                        self.held = rest.to_vec();
                        return out;
                    }
                    self.count += 1;
                    let text = &rest[HEADER..HEADER + len];
                    let at = self.open.iter().position(|(k, _)| *k == id);
                    let at = at.unwrap_or_else(|| {
                        if mark != FIRST {
                            self.lost_start.push((id, text.to_vec()));
                        }
                        self.open.push((id, Vec::new()));
                        self.open.len() - 1
                    });
                    self.open[at].1.extend_from_slice(text);
                    if mark == LAST {
                        out.extend_from_slice(&self.open.remove(at).1);
                    }
                    i += HEADER + len;
                }
                None if rest.len() < HEADER
                    && rest[1..].iter().take(3).all(|b| (0x40..=0x7F).contains(b)) =>
                {
                    // A header the feed ended in.
                    self.held = rest.to_vec();
                    return out;
                }
                None => {
                    out.push(rest[0]);
                    i += 1;
                }
            }
        }
        out
    }

    /// What is left at the end of the output: the lines without a last
    /// piece, as they stand, and the bytes of a piece cut short. It also
    /// writes the report (`report`).
    pub fn finish(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        for (id, text) in self.open.drain(..) {
            self.report.push(format!(
                "xtask: console: the line of writer {id} never got its last piece ({} bytes): {}",
                text.len(),
                shown(&text)
            ));
            out.extend_from_slice(&text);
        }
        for (id, text) in self.lost_start.drain(..) {
            self.report.push(format!(
                "xtask: console: a piece of writer {id} came with no first piece before it: {}",
                shown(&text)
            ));
        }
        out.append(&mut self.held);
        out
    }

    /// The lines that `finish` found wrong with the stream: lines that never got their last
    /// piece and pieces with no beginning. A run stopped at its marker can leave one line open
    /// legitimately, so a report is no failure of the probe; it is a line of the run's output
    /// for whoever reads it.
    pub fn report(&self) -> &[String] {
        &self.report
    }
}

/// The start of `text` as a line of a report shows it.
fn shown(text: &[u8]) -> String {
    let text = String::from_utf8_lossy(text);
    let mut shown: String = text.chars().take(80).collect();
    if text.chars().count() > 80 {
        shown.push_str("...");
    }
    format!("{shown:?}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pieces(id: u32, line: &[u8]) -> Vec<Vec<u8>> {
        let chunks: Vec<&[u8]> = line.chunks(console_line::PAYLOAD).collect();
        let n = chunks.len();
        chunks
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let mut out = [0; 64];
                let len = if i == 0 {
                    console_line::first_piece(id, c, &mut out)
                } else {
                    console_line::piece(id, i + 1 == n, c, &mut out)
                };
                out[..len].to_vec()
            })
            .collect()
    }

    #[test]
    fn pieces_among_other_text_come_back_whole() {
        let line =
            b"virtio-net: virtio-mmio at 0xa000e00, line 55, status 0x0, mac 52:54:00:12:34:56\n";
        let p = pieces(77, line);
        assert!(p.len() > 1);
        let mut stream = Vec::new();
        stream.extend_from_slice(&p[0]);
        stream.extend_from_slice(b"virtio-rng: seeded\n");
        stream.extend_from_slice(&p[1]);
        // Fed in cuts through every header and text.
        for cut in 1..stream.len() {
            let mut u = Untag::default();
            let mut out = u.feed(&stream[..cut]);
            out.extend(u.feed(&stream[cut..]));
            out.extend(u.finish());
            let mut want = b"virtio-rng: seeded\n".to_vec();
            want.extend_from_slice(line);
            assert_eq!(
                String::from_utf8_lossy(&out),
                String::from_utf8_lossy(&want),
                "cut {cut}"
            );
        }
    }

    #[test]
    fn a_whole_multi_piece_line_survives_another_writers_records_between() {
        // The line of the wfd demo that another writer's record cut in two.
        let line = b"wfd-demo: no device while the screen of the first revision is open, and its buffer is untouched\n";
        let p = pieces(9, line);
        assert!(p.len() >= 2);
        let other = b"gpu: screen released\n";
        let mut stream = Vec::new();
        for (i, piece) in p.iter().enumerate() {
            stream.extend_from_slice(piece);
            if i + 1 < p.len() {
                stream.extend_from_slice(other);
            }
        }
        // A second line of another writer comes in pieces too, between the
        // pieces of the first.
        let second =
            b"virtio-net: virtio-mmio at 0xa000e00, line 55, status 0x0, mac 52:54:00:12:34:56\n";
        let q = pieces(10, second);
        let mut mixed = Vec::new();
        mixed.extend_from_slice(&p[0]);
        mixed.extend_from_slice(&q[0]);
        for piece in &p[1..] {
            mixed.extend_from_slice(piece);
        }
        for piece in &q[1..] {
            mixed.extend_from_slice(piece);
        }
        for (stream, want) in [
            (stream, [&other.repeat(p.len() - 1)[..], &line[..]].concat()),
            (mixed, [&line[..], &second[..]].concat()),
        ] {
            // Fed whole, and in cuts through every header and text.
            for cut in 0..=stream.len() {
                let mut u = Untag::default();
                let mut out = u.feed(&stream[..cut]);
                out.extend(u.feed(&stream[cut..]));
                out.extend(u.finish());
                assert_eq!(
                    String::from_utf8_lossy(&out),
                    String::from_utf8_lossy(&want),
                    "cut {cut}"
                );
            }
        }
    }

    /// Two writers at once (#711). The plain kernel writes each record of a long line without its
    /// header, so the bytes of the second writer land inside the first one's line and nothing can
    /// put it back. The kernel that keeps the headers (`keep-pieces`) delivers the same records
    /// with them, and `Untag` returns both lines whole. This is the case of 22.12: a record of the
    /// network service cut a checked line of the probe `net-probe` on an image with no console
    /// service.
    #[test]
    fn two_writers_cut_a_line_on_the_plain_kernel_and_not_on_the_keeping_one() {
        let first = b"net-probe: config 10.0.2.15/24 gw 10.0.2.2 dns 10.0.2.3 macnet: frames rx 0 listen_sho 52:54:00:12:34:56\n";
        let second =
            b"virtio-net: virtio-mmio at 0xa000e00, line 55, status 0x0, mac 52:54:00:12:34:56\n";
        let p = pieces(21, first);
        let q = pieces(22, second);
        assert!(p.len() >= 2 && q.len() >= 2);
        // The order in which the records reached the port: the writers alternate.
        let order: Vec<&Vec<u8>> = p.iter().zip(&q).flat_map(|(a, b)| [a, b]).collect();
        let keeping: Vec<u8> = order.iter().flat_map(|r| r.iter().copied()).collect();
        let plain: Vec<u8> = order
            .iter()
            .flat_map(|r| r[console_line::HEADER..].iter().copied())
            .collect();
        let mut u = Untag::default();
        let mut kept = u.feed(&keeping);
        kept.extend(u.finish());
        let kept = String::from_utf8_lossy(&kept).into_owned();
        assert!(kept.contains(std::str::from_utf8(first).unwrap()), "{kept}");
        assert!(
            kept.contains(std::str::from_utf8(second).unwrap()),
            "{kept}"
        );
        let mut u = Untag::default();
        let mut cut = u.feed(&plain);
        cut.extend(u.finish());
        let cut = String::from_utf8_lossy(&cut).into_owned();
        assert!(!cut.contains(std::str::from_utf8(first).unwrap()), "{cut}");
        assert!(!cut.contains(std::str::from_utf8(second).unwrap()), "{cut}");
    }

    #[test]
    fn a_line_without_its_last_piece_and_a_piece_without_its_first_are_reported() {
        let line = b"wfd-demo: no device while the screen of the first revision is open, and its buffer is untouched\n";
        let p = pieces(31, line);
        assert!(p.len() >= 2);
        // The first piece only: the line stays open.
        let mut u = Untag::default();
        assert!(u.feed(&p[0]).is_empty());
        let rest = u.finish();
        assert!(!rest.is_empty());
        assert_eq!(u.report().len(), 1, "{:?}", u.report());
        assert!(u.report()[0].contains("never got its last piece"));
        assert!(u.report()[0].contains("wfd-demo"));
        // The last piece only: its text comes out as it stands, and the report names it.
        let mut u = Untag::default();
        let out = u.feed(p.last().unwrap());
        assert!(!out.is_empty());
        assert!(u.finish().is_empty());
        assert_eq!(u.report().len(), 1, "{:?}", u.report());
        assert!(u.report()[0].contains("no first piece"));
        // A whole line reports nothing.
        let mut u = Untag::default();
        for piece in &p {
            u.feed(piece);
        }
        u.finish();
        assert!(u.report().is_empty());
    }

    #[test]
    fn text_without_pieces_is_as_it_is() {
        let mut u = Untag::default();
        assert_eq!(u.feed(b"plain \x1e text \x1f\n"), b"plain \x1e text \x1f\n");
        assert!(u.finish().is_empty());
    }
}
