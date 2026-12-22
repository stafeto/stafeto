// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The server identity of the VPN image on init's side: what init reads from the page of
//! `abi::INIT_IDENTITY`, in which order it takes the key out, and what it does with the key given
//! the state of the page and the line `identity boot` of the user data. The program only maps
//! the pages and prints the line; the decisions are here, so that `cargo test -p init` holds them.
//!
//! The key is never printed: this module has no `Debug` for a type that holds it, and its lines
//! name the state and the code, never a byte.

use abi::{
    IDENTITY_FAILED, IDENTITY_FAILED_BAD_TREE, IDENTITY_FAILED_COMMAND, IDENTITY_FAILED_LACKS,
    IDENTITY_FAILED_NO_ENTROPY, IDENTITY_FAILED_NO_TPM, IDENTITY_FAILED_PROTOCOL,
    IDENTITY_FAILED_ZERO_SEED, IDENTITY_NONE, IDENTITY_READY, IDENTITY_TAKEN, INIT_IDENTITY_AT,
    INIT_IDENTITY_BYTES,
};
use core::sync::atomic::{AtomicU32, Ordering};

/// A key init holds for a moment: no `Debug`, wiped when it goes.
pub struct Key([u8; INIT_IDENTITY_BYTES]);

impl Key {
    pub const fn new() -> Key {
        Key([0; INIT_IDENTITY_BYTES])
    }

    pub fn bytes(&self) -> &[u8; INIT_IDENTITY_BYTES] {
        &self.0
    }

    fn is_zero(&self) -> bool {
        self.0.iter().all(|&b| b == 0)
    }
}

impl Default for Key {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

pub use proto_init::wipe;

/// The page of `abi::INIT_IDENTITY` (layout at the constant), aligned like the page it is
/// mapped over.
#[repr(C, align(4096))]
pub struct Page {
    state: AtomicU32,
    code: u32,
    seed: [u8; INIT_IDENTITY_BYTES],
    rest: [u8; 4096 - INIT_IDENTITY_AT - INIT_IDENTITY_BYTES],
}

/// What the page held when init looked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seen {
    /// A key of 32 bytes that is not all zero; it is in the `Key` init passed.
    Ready,
    /// The loader found no TPM and was not asked for one.
    None,
    /// The identity failed with this code of the loader or the kernel.
    Failed(u32),
    /// The state of a page that was read already: nothing to read.
    Taken,
    /// A state no one writes.
    Unknown(u32),
}

impl Page {
    pub const fn new(state: u32, code: u32) -> Page {
        Page {
            state: AtomicU32::new(state),
            code,
            seed: [0; INIT_IDENTITY_BYTES],
            rest: [0; 4096 - INIT_IDENTITY_AT - INIT_IDENTITY_BYTES],
        }
    }

    /// The state word, read with Acquire order.
    pub fn state(&self) -> u32 {
        self.state.load(Ordering::Acquire)
    }

    pub fn seed(&self) -> &[u8; INIT_IDENTITY_BYTES] {
        &self.seed
    }

    /// Puts a seed into the page, as the kernel does (for the host tests).
    pub fn put(&mut self, seed: &[u8; INIT_IDENTITY_BYTES]) {
        self.seed = *seed;
    }

    pub fn rest_is_zero(&self) -> bool {
        self.rest.iter().all(|&b| b == 0)
    }
}

/// Reads the page once: the first word first. In the state READY the 32 bytes are copied into
/// `key`, then TAKEN is stored (Release), then the barrier, then the key bytes of the page, and
/// only those, are wiped. A late reader of the page sees READY over the whole key, or TAKEN: the
/// reverse order shows it READY over a key that is partly gone. Any other state is returned as
/// it is, and the page is left as it is.
pub fn take(page: &mut Page, key: &mut Key) -> Seen {
    take_with(page, key, |_| {})
}

/// `take`, with `look` called with the page after each step, as a late reader would see it (the
/// host tests check what it sees).
pub fn take_with(page: &mut Page, key: &mut Key, mut look: impl FnMut(&Page)) -> Seen {
    let code = page.code;
    match page.state() {
        IDENTITY_READY => {
            key.0 = page.seed;
            look(page);
            #[cfg(not(feature = "break-identity-order"))]
            {
                page.state.store(IDENTITY_TAKEN, Ordering::Release);
                look(page);
                core::sync::atomic::fence(Ordering::SeqCst);
                #[cfg(not(feature = "break-identity-keep"))]
                wipe(&mut page.seed);
            }
            #[cfg(feature = "break-identity-order")]
            {
                // The order of the first draft: the key goes, then the state says so.
                wipe(&mut page.seed);
                look(page);
                page.state.store(IDENTITY_TAKEN, Ordering::Release);
            }
            look(page);
            if key.is_zero() {
                Seen::Failed(IDENTITY_FAILED_ZERO_SEED)
            } else {
                Seen::Ready
            }
        }
        IDENTITY_NONE => Seen::None,
        IDENTITY_FAILED => Seen::Failed(code),
        IDENTITY_TAKEN => Seen::Taken,
        other => Seen::Unknown(other),
    }
}

/// What init does with the key of the page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Use {
    /// The key of the TPM is the server key of this boot (`proto_init::KEY_READY`).
    Tpm,
    /// The key of this boot is drawn by the first instance of `wgd` (`KEY_DRAW`).
    Draw,
    /// No key and no tunnel this boot (`KEY_NONE`).
    Nothing,
}

/// The reason the TPM gave no identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    Code(u32),
    Taken,
    Unknown(u32),
}

impl core::fmt::Display for Reason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Reason::Code(IDENTITY_FAILED_COMMAND) => f.write_str("a command of the TPM failed"),
            Reason::Code(IDENTITY_FAILED_LACKS) => f.write_str("the TPM lacks a command"),
            Reason::Code(IDENTITY_FAILED_NO_ENTROPY) => {
                f.write_str("no source of random bytes at boot")
            }
            Reason::Code(IDENTITY_FAILED_PROTOCOL) => {
                f.write_str("the TPM protocol could not be used")
            }
            Reason::Code(IDENTITY_FAILED_NO_TPM) => f.write_str("the TPM says it is not present"),
            Reason::Code(IDENTITY_FAILED_BAD_TREE) => {
                f.write_str("the device tree of the boot is malformed")
            }
            Reason::Code(IDENTITY_FAILED_ZERO_SEED) => f.write_str("the identity is all zero"),
            Reason::Code(code) => write!(f, "code {code}"),
            Reason::Taken => f.write_str("the identity page was read before"),
            Reason::Unknown(state) => write!(f, "the identity page has the state {state}"),
        }
    }
}

/// The line init says about the server key, once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Line {
    FromTpm,
    NoTpm,
    Requested,
    RequestedAfter(Reason),
    NoTunnel(Reason),
}

impl core::fmt::Display for Line {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Line::FromTpm => f.write_str("the server key comes from the TPM of this instance"),
            Line::NoTpm => {
                f.write_str("this server key lasts until the next boot: no TPM on this instance")
            }
            Line::Requested => f.write_str(
                "this server key lasts until the next boot: identity boot is set in the user data",
            ),
            Line::RequestedAfter(why) => write!(
                f,
                "this server key lasts until the next boot: identity boot is set and the TPM gave no identity ({why})"
            ),
            Line::NoTunnel(why) => write!(
                f,
                "no tunnel: the TPM gave no identity ({why}); stop and start the instance once, and only if the TPM fails again add the line \"identity boot\" to the user data: it gives a new key at every boot, and every client must then take the new public key"
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    pub key: Use,
    pub line: Line,
}

/// The plan for what `take` saw and whether the user data hold the line `identity boot`.
///
/// * READY: the key of the TPM, unless `identity boot` asks for one per boot (the key of the TPM
///   is then dropped and wiped).
/// * NONE: a key for this boot, and the line says why.
/// * FAILED, TAKEN and a state no one writes: no key, no tunnel, and the line names the way out
///   (`identity boot`); with that line the tunnel starts on a key for this boot, and the line
///   says the TPM gave none.
pub fn decide(seen: Seen, identity_boot: bool) -> Plan {
    let why = match seen {
        Seen::Ready if identity_boot => {
            return Plan {
                key: Use::Draw,
                line: Line::Requested,
            };
        }
        Seen::Ready => {
            return Plan {
                key: Use::Tpm,
                line: Line::FromTpm,
            };
        }
        Seen::None if identity_boot => {
            return Plan {
                key: Use::Draw,
                line: Line::Requested,
            };
        }
        Seen::None => {
            return Plan {
                key: Use::Draw,
                line: Line::NoTpm,
            };
        }
        Seen::Failed(code) => Reason::Code(code),
        Seen::Taken => Reason::Taken,
        Seen::Unknown(state) => Reason::Unknown(state),
    };
    if identity_boot {
        Plan {
            key: Use::Draw,
            line: Line::RequestedAfter(why),
        }
    } else {
        Plan {
            key: Use::Nothing,
            line: Line::NoTunnel(why),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; INIT_IDENTITY_BYTES] = {
        let mut s = [0; INIT_IDENTITY_BYTES];
        let mut i = 0;
        while i < s.len() {
            s[i] = 0xa0 + i as u8;
            i += 1;
        }
        s
    };

    fn ready() -> Box<Page> {
        let mut page = Box::new(Page::new(IDENTITY_READY, 0));
        page.put(&SEED);
        page
    }

    #[test]
    fn the_page_is_one_page() {
        assert_eq!(core::mem::size_of::<Page>(), 4096);
        assert_eq!(core::mem::align_of::<Page>(), 4096);
    }

    /// A late reader sees READY over the whole key or TAKEN, never READY over a key that is
    /// partly or wholly gone. Fails with `break-identity-order`.
    #[test]
    fn a_late_reader_never_sees_ready_over_a_wiped_key() {
        let mut page = ready();
        let mut key = Key::new();
        let mut looks = 0;
        let seen = take_with(&mut page, &mut key, |p| {
            looks += 1;
            assert!(
                p.state() != IDENTITY_READY || *p.seed() == SEED,
                "READY over a key that is partly gone (look {looks})"
            );
        });
        assert!(looks >= 3);
        assert_eq!(seen, Seen::Ready);
        assert_eq!(key.bytes(), &SEED);
        assert_eq!(page.state(), IDENTITY_TAKEN);
    }

    /// The key bytes are wiped and nothing else of the page changes. Fails with
    /// `break-identity-keep`.
    #[test]
    fn the_key_bytes_are_wiped_after_the_read_and_the_rest_stays() {
        let mut page = ready();
        page.code = 0;
        let mut key = Key::new();
        take(&mut page, &mut key);
        assert_eq!(page.seed(), &[0; INIT_IDENTITY_BYTES]);
        assert!(page.rest_is_zero());
        assert_eq!(page.code, 0);
    }

    #[test]
    fn a_second_look_finds_taken_and_no_key() {
        let mut page = ready();
        let mut first = Key::new();
        assert_eq!(take(&mut page, &mut first), Seen::Ready);
        let mut second = Key::new();
        assert_eq!(take(&mut page, &mut second), Seen::Taken);
        assert_eq!(second.bytes(), &[0; INIT_IDENTITY_BYTES]);
        assert_eq!(page.state(), IDENTITY_TAKEN);
    }

    #[test]
    fn none_failed_and_odd_states_are_returned_as_they_are() {
        let mut key = Key::new();
        let mut page = Box::new(Page::new(IDENTITY_NONE, 0));
        assert_eq!(take(&mut page, &mut key), Seen::None);
        assert_eq!(page.state(), IDENTITY_NONE);
        let mut page = Box::new(Page::new(IDENTITY_FAILED, IDENTITY_FAILED_LACKS));
        assert_eq!(
            take(&mut page, &mut key),
            Seen::Failed(IDENTITY_FAILED_LACKS)
        );
        let mut page = Box::new(Page::new(77, 0));
        assert_eq!(take(&mut page, &mut key), Seen::Unknown(77));
        assert_eq!(key.bytes(), &[0; INIT_IDENTITY_BYTES]);
    }

    /// The kernel never makes a READY page of zeros; init refuses one all the same.
    #[test]
    fn an_all_zero_key_is_refused() {
        let mut page = Box::new(Page::new(IDENTITY_READY, 0));
        let mut key = Key::new();
        assert_eq!(
            take(&mut page, &mut key),
            Seen::Failed(IDENTITY_FAILED_ZERO_SEED)
        );
        let plan = decide(Seen::Failed(IDENTITY_FAILED_ZERO_SEED), false);
        assert_eq!(plan.key, Use::Nothing);
    }

    #[test]
    fn the_plan_for_every_state_with_and_without_identity_boot() {
        use Use::*;
        let failed = Seen::Failed(IDENTITY_FAILED_COMMAND);
        let cases = [
            (Seen::Ready, false, Tpm),
            (Seen::Ready, true, Draw),
            (Seen::None, false, Draw),
            (Seen::None, true, Draw),
            (failed, false, Nothing),
            (failed, true, Draw),
            (Seen::Taken, false, Nothing),
            (Seen::Taken, true, Draw),
            (Seen::Unknown(9), false, Nothing),
            (Seen::Unknown(9), true, Draw),
        ];
        for (seen, boot, key) in cases {
            assert_eq!(decide(seen, boot).key, key, "{seen:?} boot {boot}");
        }
    }

    #[test]
    fn the_lines_say_the_reason_and_the_way_out() {
        use std::string::ToString;
        let line = |seen, boot| decide(seen, boot).line.to_string();
        assert_eq!(
            line(Seen::None, false),
            "this server key lasts until the next boot: no TPM on this instance"
        );
        let failed = line(Seen::Failed(IDENTITY_FAILED_LACKS), false);
        assert!(failed.contains("the TPM lacks a command"), "{failed}");
        assert!(failed.contains("\"identity boot\""), "{failed}");
        assert!(failed.contains("start the instance once"), "{failed}");
        let after = line(Seen::Failed(IDENTITY_FAILED_LACKS), true);
        assert!(after.contains("identity boot is set"), "{after}");
        assert!(line(Seen::Ready, false).contains("TPM"));
        assert!(line(Seen::Taken, false).contains("read before"));
    }

    #[test]
    fn no_line_holds_a_byte_of_the_key() {
        use std::string::ToString;
        let mut page = ready();
        let mut key = Key::new();
        let seen = take(&mut page, &mut key);
        for boot in [false, true] {
            let text = decide(seen, boot).line.to_string();
            assert!(!text.chars().any(|c| c.is_ascii_digit()), "{text}");
        }
    }

    #[test]
    fn a_key_is_wiped_when_it_goes() {
        let mut slot = core::mem::MaybeUninit::new(Key::new());
        // SAFETY: initialized above; dropped once below.
        let key = unsafe { &mut *slot.as_mut_ptr() };
        key.0 = SEED;
        let at = key.0.as_ptr();
        // SAFETY: dropped in place once; the memory stays valid as `slot` lives.
        unsafe { core::ptr::drop_in_place(slot.as_mut_ptr()) };
        // SAFETY: `slot` still owns the bytes.
        let after = unsafe { core::slice::from_raw_parts(at, INIT_IDENTITY_BYTES) };
        assert!(after.iter().all(|&b| b == 0));
    }
}
