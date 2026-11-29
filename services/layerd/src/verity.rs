// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The fs-verity digest of a file (SHA-256, blocks of 4,096 bytes, no salt), computed over bytes
//! that arrive in pieces of any length. The digest is the SHA-256 of a 256-byte descriptor whose
//! root hash is the top of a Merkle tree: the data is cut into blocks (the last padded with
//! zeros), the hash of each block goes into a block of 128 hashes of the next level, and so on
//! until one hash is left. An empty file has a root hash of zeros.
//!
//! The state is one block for the data and one for each level of the tree (`LEVELS`, enough for a
//! file of 2^40 bytes) and the length: nothing is allocated, and a hash is made as soon as its
//! block is full. A file past what the levels hold is `finish`ed as `None`.

use sha2::{Digest, Sha256};

/// The bytes of a block of the tree.
pub const BLOCK: usize = 4096;
/// The hashes a block of a level holds.
const PER_BLOCK: usize = BLOCK / 32;
/// The levels of hashes: the first holds the hashes of the data blocks.
const LEVELS: usize = 4;
/// The bytes of the descriptor.
const DESCRIPTOR: usize = 256;

pub struct Verity {
    data: [u8; BLOCK],
    data_len: usize,
    levels: [[u8; BLOCK]; LEVELS],
    /// The hashes in the block of each level now, and in all since the start.
    held: [usize; LEVELS],
    pushed: [u64; LEVELS],
    /// A hash would have gone past the last level.
    overflow: bool,
    size: u64,
}

impl Verity {
    pub const fn new() -> Verity {
        Verity {
            data: [0; BLOCK],
            data_len: 0,
            levels: [[0; BLOCK]; LEVELS],
            held: [0; LEVELS],
            pushed: [0; LEVELS],
            overflow: false,
            size: 0,
        }
    }

    pub fn reset(&mut self) {
        self.data_len = 0;
        self.held = [0; LEVELS];
        self.pushed = [0; LEVELS];
        self.overflow = false;
        self.size = 0;
    }

    /// The bytes fed since the start.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The hash of `block` goes into `level` (0 is the first level of hashes); a block of hashes
    /// that fills goes up at once.
    fn push(&mut self, mut level: usize, mut hash: [u8; 32]) {
        loop {
            if level == LEVELS {
                self.overflow = true;
                return;
            }
            let at = self.held[level] * 32;
            self.levels[level][at..at + 32].copy_from_slice(&hash);
            self.held[level] += 1;
            self.pushed[level] += 1;
            if self.held[level] < PER_BLOCK {
                return;
            }
            hash = Sha256::digest(&self.levels[level][..]).into();
            self.held[level] = 0;
            level += 1;
        }
    }

    pub fn update(&mut self, mut bytes: &[u8]) {
        self.size += bytes.len() as u64;
        while !bytes.is_empty() {
            let take = (BLOCK - self.data_len).min(bytes.len());
            self.data[self.data_len..self.data_len + take].copy_from_slice(&bytes[..take]);
            self.data_len += take;
            bytes = &bytes[take..];
            if self.data_len == BLOCK {
                let hash = Sha256::digest(&self.data[..]).into();
                self.data_len = 0;
                self.push(0, hash);
            }
        }
    }

    /// The digest of the file fed so far; `None` for a file the levels cannot hold. The state is
    /// spent: `reset` before the next file.
    pub fn finish(&mut self) -> Option<[u8; 32]> {
        let mut root = [0u8; 32];
        if self.size > 0 {
            if self.data_len > 0 {
                self.data[self.data_len..].fill(0);
                let hash = Sha256::digest(&self.data[..]).into();
                self.data_len = 0;
                self.push(0, hash);
            }
            let mut level = 0;
            loop {
                if self.overflow || level == LEVELS {
                    return None;
                }
                if self.pushed[level] == 1 {
                    root.copy_from_slice(&self.levels[level][..32]);
                    break;
                }
                if self.held[level] > 0 {
                    let at = self.held[level] * 32;
                    self.levels[level][at..].fill(0);
                    let hash = Sha256::digest(&self.levels[level][..]).into();
                    self.held[level] = 0;
                    self.push(level + 1, hash);
                }
                level += 1;
            }
        }
        Some(descriptor_digest(self.size, &root))
    }
}

impl Default for Verity {
    fn default() -> Self {
        Verity::new()
    }
}

/// The digest of the descriptor of a file of `size` bytes whose root hash is `root`: version 1,
/// algorithm 1 (SHA-256), `log_blocksize` 12, no salt, the size, the root hash in 64 bytes.
fn descriptor_digest(size: u64, root: &[u8; 32]) -> [u8; 32] {
    let mut d = [0u8; DESCRIPTOR];
    d[0] = 1;
    d[1] = 1;
    // The deliberate break `break-layerd-verity-descriptor`: a block size of one byte.
    d[2] = if cfg!(feature = "break-layerd-verity-descriptor") {
        0
    } else {
        12
    };
    d[3] = 0;
    d[8..16].copy_from_slice(&size.to_le_bytes());
    d[16..48].copy_from_slice(root);
    Sha256::digest(d).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sums of `fsverity digest` (fsverity-utils 1.6) for the file of n bytes whose byte i is
    /// `(i * 31 + 7) mod 256` (the C0 note, section 2).
    const VECTORS: [(u64, &str); 12] = [
        (
            0,
            "3d248ca542a24fc62d1c43b916eae5016878e2533c88238480b26128a1f1af95",
        ),
        (
            1,
            "f30ad420d7e839002c5bfec7fe47367c7cd3759445359f0c9ac78bac40d9108f",
        ),
        (
            5,
            "0a5b3081abb41b8ef91794bf57acca99f5bf68a2f85e880e64393aa5ba7701da",
        ),
        (
            4095,
            "a5e0727a643989a278edb6b6df49df672ea2bcafdf46f568b4810818fcf694b3",
        ),
        (
            4096,
            "3cad13bf00ee15b60a1237696a9e00fe103a0cefc219f7f9902ddec33e72ca4c",
        ),
        (
            4097,
            "f1cb62ef1feb05bc757be84f91a8255db0fc05d7e14e03a1c7777dab069f1aac",
        ),
        (
            8192,
            "a284e2d0fe91489643d5e8c0c2b1b06b6a544a5696e0b216733347127ee037ad",
        ),
        (
            10000,
            "104995d2c50eb14a413388f61ba028ec20ec69e68eba82b73835f0a3b7ab8315",
        ),
        (
            524288,
            "91ee5f5518448a0e347a6cfd9c75a6efab03d7caa376e9791df312f28104f704",
        ),
        (
            524289,
            "c70e69710c65608a99d186abb84d34d672f34ccab0c4aa68084710d06e290a61",
        ),
        (
            1048576,
            "dd7a61801bf4acc8eb6df745b444c2dd34d2e1d403a18e1065ad15a6dd108dbd",
        ),
        (
            73400320,
            "3be972c92eb77f33b6d1c22b52cb548deb3bedb14e9e30feab28f15fc5823d21",
        ),
    ];

    fn hex(d: &[u8; 32]) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn digest(n: u64, piece: usize) -> [u8; 32] {
        let mut v = Verity::new();
        let mut buf = vec![0u8; piece];
        let mut at = 0u64;
        while at < n {
            let k = ((n - at) as usize).min(piece);
            for (j, b) in buf[..k].iter_mut().enumerate() {
                *b = ((at + j as u64).wrapping_mul(31).wrapping_add(7) & 255) as u8;
            }
            v.update(&buf[..k]);
            at += k as u64;
        }
        assert_eq!(v.size(), n);
        v.finish().unwrap()
    }

    #[test]
    fn the_twelve_vectors_match_in_pieces_of_one_4095_and_65536_bytes() {
        for (n, want) in VECTORS {
            for piece in [1usize, 4095, 65536] {
                // A piece of one byte over 70 MiB is 73 million calls: the longest files take the
                // two larger pieces only.
                if piece == 1 && n > 1_048_576 {
                    continue;
                }
                assert_eq!(hex(&digest(n, piece)), want, "n {n} piece {piece}");
            }
        }
    }

    #[test]
    fn a_state_is_used_again_after_reset() {
        let mut v = Verity::new();
        v.update(&[1, 2, 3]);
        let _ = v.finish();
        v.reset();
        assert_eq!(hex(&v.finish().unwrap()), VECTORS[0].1);
    }

    #[test]
    fn a_file_past_the_levels_is_refused() {
        let mut v = Verity::new();
        // A hash that has no level to go to marks the file as too long.
        v.pushed = [0; LEVELS];
        v.size = 1;
        v.overflow = true;
        assert_eq!(v.finish(), None);
    }
}
