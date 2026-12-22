// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of the loader's `tpm-probe` build: what the TPM is, which commands it has, whether
//! `GetRandom` and the derivation of section 1 of the decision work, and the fingerprint of the
//! derived key. The lines it says hold no secret, no random byte and nothing a key can be
//! recovered from. A TPM that fails, answers with an error or answers with garbage ends a step
//! with a line; the next step still runs and the caller boots on.

use crate::derive;
use crate::*;
use core::fmt::{self, Arguments, Display};
use posix_random::erase;

/// The way to the TPM: the loader's `EFI_TCG2_PROTOCOL.SubmitCommand`, or a model of a TPM in
/// the tests. `Err` carries the firmware's status.
pub trait Tpm {
    fn submit(&mut self, command: &[u8], answer: &mut [u8]) -> Result<(), u64>;

    /// Waits `millis` milliseconds between two attempts (the loader stalls the firmware's
    /// clock); the tests count the waits.
    fn pause(&mut self, _millis: u32) {}
}

/// The lines go to a function of the caller (the loader's console).
pub type Say<'a> = &'a mut dyn FnMut(Arguments<'_>);

/// The commands the derivation needs, by name.
const NEEDED: [(&str, u32); 5] = [
    ("GetCapability", CC_GET_CAPABILITY),
    ("GetRandom", CC_GET_RANDOM),
    ("CreatePrimary", CC_CREATE_PRIMARY),
    ("HMAC", CC_HMAC),
    ("FlushContext", CC_FLUSH_CONTEXT),
];

/// What the run found, for the tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Family, level and revision read.
    pub properties: bool,
    /// Reset count and restart count of the TPM's clock.
    pub clock: Option<(u32, u32)>,
    /// The list of commands read, and for each of `NEEDED` whether the TPM has it.
    pub commands: Option<[bool; 5]>,
    /// `GetRandom` gave 32 bytes that differ from the second call's.
    pub random: bool,
    /// The fingerprint of the key.
    pub fingerprint: Option<[u8; 32]>,
    /// A second derivation in the same run gave the same fingerprint.
    pub stable: bool,
}

enum Fail {
    Transport(u64),
    Wire(WireError),
    Rc(u32),
}

impl From<WireError> for Fail {
    fn from(e: WireError) -> Self {
        Fail::Wire(e)
    }
}

impl Display for Fail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Fail::Transport(status) => {
                write!(f, "SubmitCommand failed, firmware status {status:#x}")
            }
            Fail::Wire(e) => write!(f, "malformed answer: {e}"),
            Fail::Rc(rc) => {
                let name = match rc {
                    0x100 => " (TPM_RC_INITIALIZE)",
                    0x101 => " (TPM_RC_FAILURE)",
                    0x143 => " (TPM_RC_COMMAND_CODE, the command is not implemented)",
                    0x921 => " (TPM_RC_LOCKOUT)",
                    0x922 => " (TPM_RC_RETRY)",
                    _ => "",
                };
                write!(f, "response code {rc:#x}{name}")
            }
        }
    }
}

/// Sends `command` and checks the header of the answer; the answer stays in `buf`.
fn exchange<'o>(
    tpm: &mut dyn Tpm,
    command: &mut Writer,
    buf: &'o mut [u8; MAX_RESPONSE],
) -> Result<Response<'o>, Fail> {
    buf.fill(0);
    let bytes = command.finish()?;
    tpm.submit(bytes, &mut buf[..]).map_err(Fail::Transport)?;
    let response = parse_response(&buf[..])?;
    if response.code != 0 {
        return Err(Fail::Rc(response.code));
    }
    Ok(response)
}

/// The four ASCII letters of a property such as the family ("2.0"), or "?" when it has none.
struct Text(u32);

impl Display for Text {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bytes = self.0.to_be_bytes();
        let mut any = false;
        for b in bytes.iter().take_while(|&&b| b != 0) {
            let c = if b.is_ascii_graphic() {
                *b as char
            } else {
                '?'
            };
            write!(f, "{c}")?;
            any = true;
        }
        if !any {
            f.write_str("?")?;
        }
        Ok(())
    }
}

fn properties(tpm: &mut dyn Tpm, buf: &mut [u8; MAX_RESPONSE], say: Say<'_>) -> bool {
    let run = |tpm: &mut dyn Tpm, buf: &mut [u8; MAX_RESPONSE]| -> Result<[(u32, u32); 6], Fail> {
        let mut c = get_capability(CAP_TPM_PROPERTIES, PT_FAMILY_INDICATOR, 6)?;
        let response = exchange(tpm, &mut c, buf)?;
        let mut pairs = [(0u32, 0u32); 6];
        parse_properties(response.params(0)?, &mut pairs)?;
        Ok(pairs)
    };
    match run(tpm, buf) {
        Ok(pairs) => {
            let get = |tag: u32| pairs.iter().find(|p| p.0 == tag).map(|p| p.1);
            say(format_args!("tpm: GetCapability(properties): ok\n"));
            match (get(PT_FAMILY_INDICATOR), get(PT_LEVEL), get(PT_REVISION)) {
                (Some(family), Some(level), Some(revision)) => {
                    say(format_args!(
                        "tpm: version: family {} level {} revision {}.{:02}, manufacturer {}\n",
                        Text(family),
                        level,
                        revision / 100,
                        revision % 100,
                        get(PT_MANUFACTURER).map_or(Text(0), Text)
                    ));
                    true
                }
                _ => {
                    say(format_args!(
                        "tpm: the answer lacks family, level or revision\n"
                    ));
                    false
                }
            }
        }
        Err(e) => {
            say(format_args!(
                "tpm: GetCapability(properties): failed: {e}\n"
            ));
            false
        }
    }
}

/// The clock info: how many times this TPM state has been started.
fn clock(tpm: &mut dyn Tpm, buf: &mut [u8; MAX_RESPONSE], say: Say<'_>) -> Option<(u32, u32)> {
    let run = |tpm: &mut dyn Tpm, buf: &mut [u8; MAX_RESPONSE]| -> Result<(u32, u32), Fail> {
        let mut c = read_clock()?;
        let response = exchange(tpm, &mut c, buf)?;
        Ok(parse_clock(response.params(0)?)?)
    };
    match run(tpm, buf) {
        Ok((reset, restart)) => {
            say(format_args!(
                "tpm: ReadClock: ok, reset count {reset}, restart count {restart}\n"
            ));
            Some((reset, restart))
        }
        Err(e) => {
            say(format_args!("tpm: ReadClock: failed: {e}\n"));
            None
        }
    }
}

/// Which of `NEEDED` the TPM lists. At most `ROUNDS` answers of `PER_ROUND` entries.
fn commands(tpm: &mut dyn Tpm, buf: &mut [u8; MAX_RESPONSE], say: Say<'_>) -> Option<[bool; 5]> {
    const ROUNDS: usize = 4;
    const PER_ROUND: usize = 128;
    let mut have = [false; 5];
    let mut start = CC_FIRST;
    for _ in 0..ROUNDS {
        let step = (|| -> Result<(usize, bool, u16), Fail> {
            let mut c = get_capability(CAP_COMMANDS, start, PER_ROUND as u32)?;
            let response = exchange(tpm, &mut c, buf)?;
            let mut list = [0u16; PER_ROUND];
            let (n, more) = parse_commands(response.params(0)?, &mut list)?;
            for index in &list[..n] {
                for (i, (_, cc)) in NEEDED.iter().enumerate() {
                    if u32::from(*index) == *cc {
                        have[i] = true;
                    }
                }
            }
            Ok((n, more, list[..n].iter().copied().max().unwrap_or(0)))
        })();
        match step {
            Ok((n, more, last)) => {
                if !more || n == 0 {
                    break;
                }
                start = u32::from(last) + 1;
            }
            Err(e) => {
                say(format_args!("tpm: GetCapability(commands): failed: {e}\n"));
                return None;
            }
        }
    }
    say(format_args!("tpm: GetCapability(commands): ok\n"));
    let mut lacking = false;
    for (i, (name, _)) in NEEDED.iter().enumerate() {
        if !have[i] {
            say(format_args!("tpm: the TPM lacks {name}\n"));
            lacking = true;
        }
    }
    if !lacking {
        say(format_args!(
            "tpm: the TPM lists every command the probe uses\n"
        ));
    }
    Some(have)
}

/// 32 bytes from `GetRandom`, in `out`.
fn random32(
    tpm: &mut dyn Tpm,
    buf: &mut [u8; MAX_RESPONSE],
    out: &mut [u8; 32],
) -> Result<(), Fail> {
    let mut c = get_random(32)?;
    let response = exchange(tpm, &mut c, buf)?;
    let bytes = parse_digest(response.params(0)?, 32)?;
    if bytes.len() != 32 {
        return Err(Fail::Wire(WireError::Value));
    }
    out.copy_from_slice(bytes);
    erase(buf);
    Ok(())
}

fn random(tpm: &mut dyn Tpm, buf: &mut [u8; MAX_RESPONSE], say: Say<'_>) -> bool {
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    let r = random32(tpm, buf, &mut a).and_then(|()| random32(tpm, buf, &mut b));
    let ok = r.is_ok() && a != b && a.iter().any(|&x| x != a[0]);
    match r {
        Ok(()) if ok => say(format_args!(
            "tpm: GetRandom: ok, 2 x 32 bytes, they differ and are not constant\n"
        )),
        Ok(()) => say(format_args!(
            "tpm: GetRandom: answered, but the bytes are constant or repeat: not counted\n"
        )),
        Err(e) => say(format_args!("tpm: GetRandom: failed: {e}\n")),
    }
    erase(&mut a);
    erase(&mut b);
    ok
}

/// One derivation up to the identity seed: the primary key, the HMAC of the label, the flush and
/// the HKDF. The primary key is flushed whatever the HMAC did. The seed is secret: the caller
/// erases it.
fn derive_seed(
    tpm: &mut dyn Tpm,
    buf: &mut [u8; MAX_RESPONSE],
    say: Say<'_>,
) -> Result<[u8; 32], Fail> {
    let mut c = create_primary_hmac()?;
    let handle = {
        let response = exchange(tpm, &mut c, buf)?;
        // The parameters are named for the size check; their content is not needed.
        response.params(1)?;
        response.handle()?
    };
    say(format_args!(
        "tpm: CreatePrimary(owner, keyed hash template): ok\n"
    ));
    let mac = (|| -> Result<[u8; 32], Fail> {
        let mut c = hmac(handle, derive::LABEL)?;
        let response = exchange(tpm, &mut c, buf)?;
        let bytes = parse_digest(response.params(0)?, 32)?;
        <[u8; 32]>::try_from(bytes).map_err(|_| Fail::Wire(WireError::Value))
    })();
    erase(buf);
    let flushed = flush_context(handle)
        .map_err(Fail::from)
        .and_then(|mut c| exchange(tpm, &mut c, buf).map(|_| ()));
    if let Err(e) = flushed {
        say(format_args!("tpm: FlushContext: failed: {e}\n"));
    }
    let mut mac = match mac {
        Ok(mac) => {
            say(format_args!("tpm: HMAC: ok\n"));
            mac
        }
        Err(e) => {
            say(format_args!("tpm: HMAC: failed: {e}\n"));
            return Err(e);
        }
    };
    let seed = derive::private_key(&mac);
    erase(&mut mac);
    Ok(seed)
}

/// One derivation: the identity seed and the fingerprint of its public key.
fn derive_once(
    tpm: &mut dyn Tpm,
    buf: &mut [u8; MAX_RESPONSE],
    say: Say<'_>,
) -> Result<[u8; 32], Fail> {
    let mut private = derive_seed(tpm, buf, say)?;
    let fingerprint = derive::fingerprint(&private);
    erase(&mut private);
    Ok(fingerprint)
}

/// Why `identity_seed` gave none: a command failed or answered garbage.
pub const FAILED_COMMAND: u32 = 1;
/// Why `identity_seed` gave none: the TPM does not implement a command (`TPM_RC_COMMAND_CODE`).
pub const FAILED_LACKS: u32 = 2;
/// How many times a derivation is tried before it is given up.
pub const ATTEMPTS: usize = 3;
/// The pause between two attempts, in milliseconds. A try that fails at once (a TPM that is still
/// starting) gets a moment before the next; the pauses of one call add up to at most
/// `(ATTEMPTS - 1) * PAUSE_MS`, and a loader that derives the identity and asks for random
/// bytes waits at most twice that, `MAX_WAIT_MS`, in all.
pub const PAUSE_MS: u32 = 100;
/// The most the pauses of the identity and the random bytes add up to, in milliseconds.
pub const MAX_WAIT_MS: u32 = 2 * (ATTEMPTS as u32 - 1) * PAUSE_MS;

/// The identity failure code (`abi::IDENTITY_FAILED_PROTOCOL`): the protocol could not be
/// looked up, opened or asked.
pub const FAILED_PROTOCOL: u32 = 4;
/// The identity failure code (`abi::IDENTITY_FAILED_NO_TPM`): the protocol is there and says
/// that no TPM is present.
pub const FAILED_NO_TPM: u32 = 5;
/// `EFI_NOT_FOUND`: the status of a lookup of a protocol no handle has.
pub const EFI_NOT_FOUND: u64 = (1 << 63) | 14;

/// What a failed lookup of `EFI_TCG2_PROTOCOL` with firmware status `status` means: only
/// NOT_FOUND is "no TPM on this machine" (`None`: the server keeps a key for one boot and says
/// so); every other error is a failure with a code of its own. A key must never change without
/// the owner asking.
pub fn lookup_failure(status: u64) -> Option<u32> {
    (status != EFI_NOT_FOUND).then_some(FAILED_PROTOCOL)
}

/// What the protocol's answer to `GetCapability` means for the identity: a TPM that is said not
/// to be present is a failure (`FAILED_NO_TPM`); "no TPM" is the lookup alone.
pub fn presence_failure(present: bool) -> Option<u32> {
    (!present).then_some(FAILED_NO_TPM)
}

/// The identity seed for the loader: `derive_seed` up to `ATTEMPTS` times, each failure said. The
/// seed is secret and the caller erases it; on failure the code is `FAILED_LACKS` when the last
/// answer said the command is not implemented, `FAILED_COMMAND` otherwise.
pub fn identity_seed(tpm: &mut dyn Tpm, say: Say<'_>) -> Result<[u8; 32], u32> {
    let mut buf = [0u8; MAX_RESPONSE];
    let mut code = FAILED_COMMAND;
    for attempt in 1..=ATTEMPTS {
        if attempt > 1 {
            tpm.pause(PAUSE_MS);
        }
        match derive_seed(tpm, &mut buf, say) {
            Ok(seed) => {
                erase(&mut buf);
                return Ok(seed);
            }
            Err(e) => {
                code = if matches!(e, Fail::Rc(0x143)) {
                    FAILED_LACKS
                } else {
                    FAILED_COMMAND
                };
                say(format_args!(
                    "tpm: identity attempt {attempt} of {ATTEMPTS} failed: {e}\n"
                ));
            }
        }
    }
    erase(&mut buf);
    Err(code)
}

/// 32 bytes of `TPM2_GetRandom` for the loader's entropy seed, up to `ATTEMPTS` times. Secret:
/// the caller erases them.
pub fn random_bytes(tpm: &mut dyn Tpm, say: Say<'_>) -> Option<[u8; 32]> {
    let mut buf = [0u8; MAX_RESPONSE];
    let mut out = [0u8; 32];
    for attempt in 1..=ATTEMPTS {
        if attempt > 1 {
            tpm.pause(PAUSE_MS);
        }
        match random32(tpm, &mut buf, &mut out) {
            Ok(()) => {
                erase(&mut buf);
                return Some(out);
            }
            Err(e) => say(format_args!(
                "tpm: GetRandom attempt {attempt} of {ATTEMPTS} failed: {e}\n"
            )),
        }
    }
    erase(&mut buf);
    erase(&mut out);
    None
}

struct Hex<'a>(&'a [u8]);

impl Display for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// The whole probe against `tpm`.
pub fn run(tpm: &mut dyn Tpm, say: Say<'_>) -> Report {
    let mut buf = [0u8; MAX_RESPONSE];
    let mut report = Report {
        properties: properties(tpm, &mut buf, say),
        ..Report::default()
    };
    report.clock = clock(tpm, &mut buf, say);
    report.commands = commands(tpm, &mut buf, say);
    report.random = random(tpm, &mut buf, say);
    match derive_once(tpm, &mut buf, say) {
        Ok(first) => {
            report.fingerprint = Some(first);
            say(format_args!("tpm: identity fingerprint {}\n", Hex(&first)));
            match derive_once(tpm, &mut buf, say) {
                Ok(second) => {
                    report.stable = second == first;
                    say(format_args!(
                        "tpm: second derivation in this boot: {}\n",
                        if report.stable {
                            "same fingerprint"
                        } else {
                            "DIFFERENT fingerprint"
                        }
                    ));
                }
                Err(e) => {
                    say(format_args!("tpm: second derivation failed: {e}\n"));
                }
            }
        }
        Err(e) => say(format_args!("tpm: no identity fingerprint: {e}\n")),
    }
    erase(&mut buf);
    report
}
