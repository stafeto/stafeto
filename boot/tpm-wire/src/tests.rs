// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Host tests: the encodings of the commands byte by byte, the parsers on good, short and
//! hostile answers, the derivation against published vectors, and the whole probe against a
//! model of a TPM (a good one, one without commands, one that answers with errors, one with
//! garbage, one that cannot be reached).

extern crate std;

use crate::derive::{hkdf_sha256, hmac_sha256};
use crate::probe::{self, Tpm};
use crate::*;
use std::string::String;
use std::vec::Vec;

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn bytes(mut w: Writer) -> Vec<u8> {
    w.finish().unwrap().to_vec()
}

#[test]
fn commands_encode_as_the_specification_says() {
    assert_eq!(
        bytes(get_capability(CAP_TPM_PROPERTIES, PT_FAMILY_INDICATOR, 6).unwrap()),
        hex("8001 00000016 0000017a 00000006 00000100 00000006")
    );
    assert_eq!(bytes(read_clock().unwrap()), hex("8001 0000000a 00000181"));
    assert_eq!(
        bytes(get_random(32).unwrap()),
        hex("8001 0000000c 0000017b 0020")
    );
    assert_eq!(
        bytes(flush_context(0x8000_0000).unwrap()),
        hex("8001 0000000e 00000165 80000000")
    );
    // CreatePrimary: owner, password session, empty sensitive, the 16-byte template.
    assert_eq!(
        bytes(create_primary_hmac().unwrap()),
        hex(
            "8002 00000039 00000131 40000001 00000009 40000009 0000 00 0000
             0004 0000 0000
             0010 0008 000b 00040472 0000 0005 000b 0000
             0000 00000000"
        )
    );
    assert_eq!(
        bytes(hmac(0x8000_0001, b"ab").unwrap()),
        hex("8002 00000021 00000155 80000001 00000009 40000009 0000 00 0000 0002 6162 000b")
    );
}

#[test]
fn a_command_that_does_not_fit_is_refused() {
    let long = [0u8; MAX_COMMAND];
    assert_eq!(hmac(0x8000_0000, &long).err(), Some(WireError::Overflow));
    let mut w = Writer::new(ST_NO_SESSIONS, 0);
    w.tpm2b(&[0u8; 70_000]);
    assert_eq!(w.finish().err(), Some(WireError::Overflow));
}

#[test]
fn the_header_is_bounded() {
    assert_eq!(parse_response(&[]).err(), Some(WireError::Truncated));
    assert_eq!(
        parse_response(&hex("8001 0000000a")).err(),
        Some(WireError::Truncated)
    );
    // Size under 10.
    assert_eq!(
        parse_response(&hex("8001 00000009 00000000")).err(),
        Some(WireError::BadSize)
    );
    // Size over the buffer.
    assert_eq!(
        parse_response(&hex("8001 0000000b 00000000")).err(),
        Some(WireError::BadSize)
    );
    assert_eq!(
        parse_response(&hex("8001 ffffffff 00000000")).err(),
        Some(WireError::BadSize)
    );
    assert_eq!(
        parse_response(&hex("8003 0000000a 00000000")).err(),
        Some(WireError::BadTag)
    );
    // The bytes after `size` are not the answer's.
    let r_bytes = hex("8001 0000000c 00000000 aabb ccdd");
    let r = parse_response(&r_bytes).unwrap();
    assert_eq!(r.body, &[0xaa, 0xbb]);
}

#[test]
fn parameters_are_bounded_by_their_size_field() {
    let ok_bytes = hex("8002 00000019 00000000 80000001 00000002 aabb 0000 00 0000");
    let ok = parse_response(&ok_bytes).unwrap();
    assert_eq!(ok.params(1).unwrap(), &[0xaa, 0xbb]);
    assert_eq!(ok.handle().unwrap(), 0x8000_0001);
    // parameterSize larger than what is left.
    let big_bytes = hex("8002 00000012 00000000 80000001 00000009 aabb");
    let big = parse_response(&big_bytes).unwrap();
    assert_eq!(big.params(1).err(), Some(WireError::Truncated));
    assert_eq!(big.params(usize::MAX).err(), Some(WireError::Count));
    assert_eq!(big.params(5).err(), Some(WireError::Truncated));
    // A handle that is no transient object.
    let bad_bytes = hex("8002 0000000e 00000000 01000001");
    let bad = parse_response(&bad_bytes).unwrap();
    assert_eq!(bad.handle().err(), Some(WireError::Value));
}

fn caps(more: u8, cap: u32, count: u32, items: &[u8]) -> Vec<u8> {
    let mut v = std::vec![more];
    v.extend(cap.to_be_bytes());
    v.extend(count.to_be_bytes());
    v.extend(items);
    v
}

#[test]
fn properties_and_commands_parse_and_reject_wrong_counts() {
    let mut pairs = [(0, 0); 4];
    let two = caps(
        0,
        CAP_TPM_PROPERTIES,
        2,
        &hex("00000100 322e3000 00000101 00000000"),
    );
    assert_eq!(parse_properties(&two, &mut pairs).unwrap(), 2);
    assert_eq!(pairs[0], (0x100, 0x322e_3000));
    // Count larger than the pairs present, than the room, absurd, and the wrong capability.
    let short = caps(0, CAP_TPM_PROPERTIES, 2, &hex("00000100 322e3000"));
    assert_eq!(
        parse_properties(&short, &mut pairs).err(),
        Some(WireError::Count)
    );
    let many = caps(0, CAP_TPM_PROPERTIES, 5, &[0u8; 40]);
    assert_eq!(
        parse_properties(&many, &mut pairs).err(),
        Some(WireError::Count)
    );
    let huge = caps(0, CAP_TPM_PROPERTIES, u32::MAX, &[0u8; 8]);
    assert_eq!(
        parse_properties(&huge, &mut pairs).err(),
        Some(WireError::Count)
    );
    let other = caps(0, CAP_COMMANDS, 0, &[]);
    assert_eq!(
        parse_properties(&other, &mut pairs).err(),
        Some(WireError::Value)
    );
    assert_eq!(
        parse_properties(&[0, 0, 0], &mut pairs).err(),
        Some(WireError::Truncated)
    );

    let mut list = [0u16; 4];
    let cmds = caps(1, CAP_COMMANDS, 2, &hex("0004017a 0000017b"));
    assert_eq!(parse_commands(&cmds, &mut list).unwrap(), (2, true));
    assert_eq!(&list[..2], &[0x17a, 0x17b]);
    let huge = caps(0, CAP_COMMANDS, u32::MAX, &[0u8; 4]);
    assert_eq!(
        parse_commands(&huge, &mut list).err(),
        Some(WireError::Count)
    );
    let over = caps(0, CAP_COMMANDS, 5, &[0u8; 20]);
    assert_eq!(
        parse_commands(&over, &mut list).err(),
        Some(WireError::Count)
    );
}

#[test]
fn the_clock_is_bounded() {
    let good = hex("0000000000001000 0000000000002000 00000003 00000001 01");
    assert_eq!(parse_clock(&good).unwrap(), (3, 1));
    for n in 0..good.len() {
        assert_eq!(parse_clock(&good[..n]).err(), Some(WireError::Truncated));
    }
}

#[test]
fn a_digest_is_bounded() {
    assert_eq!(parse_digest(&hex("0002 aabb"), 32).unwrap(), &[0xaa, 0xbb]);
    assert_eq!(
        parse_digest(&hex("0003 aabb"), 32).err(),
        Some(WireError::Truncated)
    );
    assert_eq!(
        parse_digest(&hex("0002 aabb"), 1).err(),
        Some(WireError::Count)
    );
    assert_eq!(parse_digest(&[0], 32).err(), Some(WireError::Truncated));
}

#[test]
fn hmac_matches_rfc_4231() {
    // Test case 2.
    assert_eq!(
        hmac_sha256(b"Jefe", b"what do ya want for nothing?").to_vec(),
        hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    );
    // Test case 6: a key longer than the block.
    assert_eq!(
        hmac_sha256(
            &[0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        )
        .to_vec(),
        hex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
    );
}

#[test]
fn hkdf_matches_rfc_5869() {
    // Test case 1, whose output of 42 bytes starts with the first block.
    let out = hkdf_sha256(
        &hex("000102030405060708090a0b0c"),
        &[0x0b; 22],
        &hex("f0f1f2f3f4f5f6f7f8f9"),
    );
    assert_eq!(
        out.to_vec(),
        hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf")
    );
}

#[test]
fn x25519_public_key_matches_rfc_7748() {
    // The scalar of section 6.1 (Alice) gives her published public key.
    let private: [u8; 32] = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        .try_into()
        .unwrap();
    let public = x25519_dalek::x25519(private, x25519_dalek::X25519_BASEPOINT_BYTES);
    assert_eq!(
        public.to_vec(),
        hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    );
}

// ---- a model of a TPM ------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Good,
    /// The commands in the list answer TPM_RC_COMMAND_CODE and are not listed.
    Lacks(&'static [u32]),
    /// Every command answers this response code.
    Rc(u32),
    /// Every answer is these bytes.
    Garbage(&'static [u8]),
    /// SubmitCommand fails with this status.
    Down(u64),
}

struct Model {
    /// The TPM's own secret: a different instance has another.
    seed: u8,
    mode: Mode,
    /// The counter that makes GetRandom differ.
    ticks: u8,
    sent: Vec<u32>,
    /// The waits between attempts, in milliseconds.
    pauses: Vec<u32>,
}

fn answer(tag: u16, code: u32, handles: &[u32], params: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    for h in handles {
        body.extend(h.to_be_bytes());
    }
    if tag == ST_SESSIONS {
        body.extend((params.len() as u32).to_be_bytes());
        body.extend(params);
        body.extend(hex("0000 00 0000"));
    } else {
        body.extend(params);
    }
    let mut v = Vec::new();
    v.extend(tag.to_be_bytes());
    v.extend(((HEADER + body.len()) as u32).to_be_bytes());
    v.extend(code.to_be_bytes());
    v.extend(body);
    v
}

impl Model {
    fn new(seed: u8, mode: Mode) -> Self {
        Model {
            seed,
            mode,
            ticks: 0,
            sent: Vec::new(),
            pauses: Vec::new(),
        }
    }

    fn reply(&mut self, command: &[u8]) -> Vec<u8> {
        let cc = u32::from_be_bytes(command[6..10].try_into().unwrap());
        self.sent.push(cc);
        let lacks = match self.mode {
            Mode::Lacks(list) => list,
            _ => &[],
        };
        let tag = u16::from_be_bytes([command[0], command[1]]);
        if let Mode::Rc(rc) = self.mode {
            return answer(ST_NO_SESSIONS, rc, &[], &[]);
        }
        if lacks.contains(&cc) {
            return answer(ST_NO_SESSIONS, 0x143, &[], &[]);
        }
        match cc {
            CC_GET_CAPABILITY => {
                let cap = u32::from_be_bytes(command[10..14].try_into().unwrap());
                if cap == CAP_TPM_PROPERTIES {
                    let mut p = caps(0, cap, 6, &[]);
                    for (k, v) in [
                        (PT_FAMILY_INDICATOR, 0x322e_3000u32),
                        (PT_LEVEL, 0),
                        (PT_REVISION, 138),
                        (0x103, 1),
                        (0x104, 2026),
                        (PT_MANUFACTURER, 0x4e54_5a00),
                    ] {
                        p.extend(k.to_be_bytes());
                        p.extend(v.to_be_bytes());
                    }
                    answer(tag, 0, &[], &p)
                } else {
                    let mut items = Vec::new();
                    let mut n = 0;
                    for index in 0x11fu32..=0x193 {
                        if !lacks.contains(&index) {
                            items.extend((index | 0x0040_0000).to_be_bytes());
                            n += 1;
                        }
                    }
                    answer(tag, 0, &[], &caps(0, cap, n, &items))
                }
            }
            CC_GET_RANDOM => {
                self.ticks = self.ticks.wrapping_add(1);
                let mut p = std::vec![0, 32];
                p.extend((0..32u8).map(|i| i.wrapping_mul(37).wrapping_add(self.ticks)));
                answer(tag, 0, &[], &p)
            }
            CC_CREATE_PRIMARY => answer(tag, 0, &[0x8000_0000], &hex("0000 0000 0000")),
            CC_HMAC => {
                // The key of the primary is a function of the TPM's secret and the template
                // (the bytes after the handle area up to the end of the command do not hold
                // it, so the model uses the seed and the data to HMAC).
                let data = &command[command.len() - 2 - 22..command.len() - 2];
                let mac = hmac_sha256(&[self.seed; 32], data);
                let mut p = std::vec![0, 32];
                p.extend(mac);
                answer(tag, 0, &[], &p)
            }
            CC_READ_CLOCK => answer(
                tag,
                0,
                &[],
                &hex("0000000000001000 0000000000002000 00000003 00000001 01"),
            ),
            CC_FLUSH_CONTEXT => answer(tag, 0, &[], &[]),
            _ => answer(ST_NO_SESSIONS, 0x143, &[], &[]),
        }
    }
}

impl Tpm for Model {
    fn pause(&mut self, millis: u32) {
        self.pauses.push(millis);
    }

    fn submit(&mut self, command: &[u8], out: &mut [u8]) -> Result<(), u64> {
        if let Mode::Down(status) = self.mode {
            return Err(status);
        }
        let a = if let Mode::Garbage(g) = self.mode {
            g.to_vec()
        } else {
            self.reply(command)
        };
        if a.len() > out.len() {
            return Err(0x8000_0000_0000_0005);
        }
        out[..a.len()].copy_from_slice(&a);
        Ok(())
    }
}

fn run(model: &mut Model) -> (probe::Report, String) {
    let mut text = String::new();
    let report = probe::run(model, &mut |args| {
        use std::fmt::Write;
        text.write_fmt(args).unwrap();
    });
    (report, text)
}

#[test]
fn a_good_tpm_gives_a_stable_fingerprint_and_nothing_secret_is_said() {
    let mut a = Model::new(1, Mode::Good);
    let (r1, text) = run(&mut a);
    assert!(r1.properties && r1.random && r1.stable);
    assert_eq!(r1.clock, Some((3, 1)));
    assert!(text.contains("ReadClock: ok, reset count 3, restart count 1"));
    assert_eq!(r1.commands, Some([true; 5]));
    let f1 = r1.fingerprint.unwrap();
    assert!(text.contains("family 2.0 level 0 revision 1.38"));
    assert!(text.contains(&std::format!(
            "identity fingerprint {}",
            f1.iter()
                .map(|b| std::format!("{b:02x}"))
                .collect::<String>()
        )));
    // The same TPM again (a reboot): the same fingerprint. Another TPM: another.
    let (r2, _) = run(&mut Model::new(1, Mode::Good));
    assert_eq!(r2.fingerprint, Some(f1));
    let (r3, _) = run(&mut Model::new(2, Mode::Good));
    assert_ne!(r3.fingerprint, Some(f1));
    // The primary key is flushed after every derivation.
    let flushes = a.sent.iter().filter(|&&c| c == CC_FLUSH_CONTEXT).count();
    assert_eq!(flushes, 2);
    // No line holds the private key or the HMAC.
    let mac = hmac_sha256(&[1; 32], derive::LABEL);
    let private = derive::private_key(&mac);
    for secret in [&mac, &private] {
        let h: String = secret.iter().map(|b| std::format!("{b:02x}")).collect();
        assert!(!text.contains(&h));
    }
}

#[test]
fn a_tpm_without_commands_is_reported_by_name() {
    let (r, text) = run(&mut Model::new(
        1,
        Mode::Lacks(&[CC_HMAC, CC_CREATE_PRIMARY]),
    ));
    assert_eq!(r.commands, Some([true, true, false, false, true]));
    assert!(text.contains("the TPM lacks HMAC"));
    assert!(text.contains("the TPM lacks CreatePrimary"));
    assert!(text.contains("response code 0x143"));
    assert_eq!(r.fingerprint, None);
    assert!(r.random);
}

#[test]
fn a_tpm_that_answers_with_errors_ends_each_step_with_a_line() {
    let (r, text) = run(&mut Model::new(1, Mode::Rc(0x101)));
    assert_eq!(r, probe::Report::default());
    assert!(
        text.contains("GetCapability(properties): failed: response code 0x101 (TPM_RC_FAILURE)")
    );
    assert!(text.contains("GetRandom: failed"));
    assert!(text.contains("no identity fingerprint"));
}

#[test]
fn an_unreachable_tpm_and_garbage_end_with_lines() {
    let (r, text) = run(&mut Model::new(1, Mode::Down(0x8000_0000_0000_0007)));
    assert_eq!(r, probe::Report::default());
    assert!(text.contains("firmware status 0x8000000000000007"));
    for garbage in [
        &[][..],
        &[0xff; 3][..],
        &[0x80, 0x01, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0][..],
    ] {
        let (r, text) = run(&mut Model::new(1, Mode::Garbage(garbage)));
        assert_eq!(r, probe::Report::default());
        assert!(text.contains("failed") || text.contains("no identity"));
    }
}

// ---- a property test: no answer makes a parser panic or read past its input --------------

struct Xorshift(u64);

impl Xorshift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// Every parser and the whole probe on `data`, as an answer. Returns nothing: the test is that
/// it returns at all, and that the parsed slices lie inside `data`.
pub(crate) fn feed(data: &[u8]) {
    if let Ok(r) = parse_response(data) {
        assert!(r.body.len() + HEADER <= data.len());
        for handles in 0..3 {
            if let Ok(p) = r.params(handles) {
                assert!(p.len() <= r.body.len());
                let mut pairs = [(0, 0); 8];
                let _ = parse_properties(p, &mut pairs);
                let mut list = [0u16; 8];
                let _ = parse_commands(p, &mut list);
                let _ = parse_clock(p);
                if let Ok(d) = parse_digest(p, 32) {
                    assert!(d.len() <= 32);
                }
            }
        }
        let _ = r.handle();
    }
}

#[test]
fn random_and_mutated_answers_never_panic() {
    let mut rng = Xorshift(0x9e37_79b9_7f4a_7c15);
    // Seeds: well-formed answers, mutated byte by byte, truncated at every length.
    let mut model = Model::new(1, Mode::Good);
    let commands = [
        bytes(get_capability(CAP_TPM_PROPERTIES, PT_FAMILY_INDICATOR, 6).unwrap()),
        bytes(get_capability(CAP_COMMANDS, CC_FIRST, 128).unwrap()),
        bytes(get_random(32).unwrap()),
        bytes(create_primary_hmac().unwrap()),
        bytes(hmac(0x8000_0000, derive::LABEL).unwrap()),
        bytes(read_clock().unwrap()),
    ];
    for c in &commands {
        let good = model.reply(c);
        for len in 0..=good.len() {
            feed(&good[..len]);
        }
        for _ in 0..2000 {
            let mut m = good.clone();
            for _ in 0..1 + rng.next() % 4 {
                let i = (rng.next() as usize) % m.len();
                m[i] = rng.next() as u8;
            }
            feed(&m);
            // The size field set to every interesting value.
            m[2..6].copy_from_slice(&(rng.next() as u32).to_be_bytes());
            feed(&m);
        }
    }
    for _ in 0..5000 {
        let len = (rng.next() % 64) as usize;
        let data: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        feed(&data);
    }
    // The whole probe against random answers.
    for seed in 0..200u64 {
        let mut local = Xorshift(seed + 1);
        let len = (local.next() % 200) as usize;
        let junk: Vec<u8> = (0..len).map(|_| local.next() as u8).collect();
        let leaked: &'static [u8] = std::boxed::Box::leak(junk.into_boxed_slice());
        let _ = run(&mut Model::new(1, Mode::Garbage(leaked)));
    }
}

// ---- the identity seed for the loader, with fixed vectors ---------------------------------
//
// The vectors come from an independent computation (Python's hmac and hashlib, and the X25519
// ladder of RFC 7748 written out): HKDF-SHA-256 with a zero salt and the info `stafeto vpn
// x25519 1` over the TPM's HMAC output, the X25519 public key, and the fingerprint
// SHA-256("stafeto tpm fingerprint 1" || public key).

#[test]
fn the_derivation_matches_the_fixed_vectors() {
    let mac: [u8; 32] = core::array::from_fn(|i| i as u8);
    let seed = derive::private_key(&mac);
    assert_eq!(
        seed.to_vec(),
        hex("e25f72f3d0ab5d0465c2291f5db2b3908fc64228c0804e302721fa6af410f14c")
    );
    let public = derive::public_key(&seed);
    assert_eq!(
        public.to_vec(),
        hex("b389896731bcb7a095f76af2518405071f2c14b1a3423334346478e954000d2f")
    );
    assert_eq!(
        derive::fingerprint_of(&public).to_vec(),
        hex("004fa94b08b0cd9ad0ca0df5541fa99e335f50518cb391f219e7b82f0c4c9c29")
    );
    assert_eq!(derive::fingerprint(&seed), derive::fingerprint_of(&public));
    assert_eq!(
        std::str::from_utf8(&derive::base64(&public)).unwrap(),
        "s4mJZzG8t6CV92ryUYQFBx8sFLGjQjM0NGR46VQADS8="
    );
}

/// The label names the purpose and the version, and a change of it is a change of the key: the
/// vector of the whole chain through the model TPM, whose HMAC key is `[1; 32]`. With the break
/// `break-identity-label` this test fails.
#[test]
fn the_label_and_the_whole_chain_match_the_fixed_vector() {
    assert_eq!(derive::LABEL, b"stafeto vpn identity 1");
    let mut model = Model::new(1, Mode::Good);
    let seed = probe::identity_seed(&mut model, &mut |_| {}).unwrap();
    assert_eq!(
        seed.to_vec(),
        hex("b71e3e08bcbc51b8280b2df763da1135f92388b4fbda484c32f7ff20b9f86159")
    );
    assert_eq!(
        derive::fingerprint(&seed).to_vec(),
        hex("4da979a11ce0e27accdc61596e1fdd900eea9c1997a928da176eae0acceab39d")
    );
    // The primary key is flushed after the derivation.
    assert_eq!(model.sent.last(), Some(&CC_FLUSH_CONTEXT));
}

#[test]
fn another_tpm_gives_another_seed_and_the_same_tpm_the_same() {
    let a = probe::identity_seed(&mut Model::new(1, Mode::Good), &mut |_| {}).unwrap();
    let again = probe::identity_seed(&mut Model::new(1, Mode::Good), &mut |_| {}).unwrap();
    let b = probe::identity_seed(&mut Model::new(2, Mode::Good), &mut |_| {}).unwrap();
    assert_eq!(a, again);
    assert_ne!(a, b);
}

#[test]
fn a_failing_tpm_gives_a_code_after_three_attempts_and_no_seed() {
    let mut text = String::new();
    let mut say = |args: core::fmt::Arguments<'_>| {
        use std::fmt::Write;
        text.write_fmt(args).unwrap();
    };
    // A TPM without HMAC: the code says the command is missing.
    let mut m = Model::new(1, Mode::Lacks(&[CC_HMAC]));
    assert_eq!(
        probe::identity_seed(&mut m, &mut say),
        Err(probe::FAILED_LACKS)
    );
    assert_eq!(
        m.sent.iter().filter(|&&c| c == CC_CREATE_PRIMARY).count(),
        probe::ATTEMPTS
    );
    // Errors, garbage and an unreachable TPM: the command code.
    for mode in [Mode::Rc(0x101), Mode::Garbage(&[1, 2, 3]), Mode::Down(5)] {
        assert_eq!(
            probe::identity_seed(&mut Model::new(1, mode), &mut say),
            Err(probe::FAILED_COMMAND)
        );
    }
    assert!(text.contains("identity attempt 3 of 3 failed"));
}

#[test]
fn the_random_bytes_of_the_tpm_come_in_32_and_a_failure_is_none() {
    let bytes = probe::random_bytes(&mut Model::new(1, Mode::Good), &mut |_| {}).unwrap();
    assert_ne!(bytes, [0; 32]);
    assert_eq!(
        probe::random_bytes(
            &mut Model::new(1, Mode::Lacks(&[CC_GET_RANDOM])),
            &mut |_| {}
        ),
        None
    );
    assert_eq!(
        probe::random_bytes(&mut Model::new(1, Mode::Rc(0x101)), &mut |_| {}),
        None
    );
}

#[test]
fn only_not_found_is_no_tpm_and_a_tpm_said_absent_is_a_failure() {
    // The status the firmware gives for no handle with the protocol.
    assert_eq!(probe::lookup_failure(probe::EFI_NOT_FOUND), None);
    // Every other error of the lookup is a failure with a code of its own.
    for status in [
        0x8000_0000_0000_0002u64, // INVALID_PARAMETER
        0x8000_0000_0000_0007,    // DEVICE_ERROR, any error
        0x8000_0000_0000_000f,    // ACCESS_DENIED
        0x8000_0000_0000_0009,    // BUFFER_TOO_SMALL
        0,
    ] {
        assert_eq!(
            probe::lookup_failure(status),
            Some(probe::FAILED_PROTOCOL),
            "{status:#x}"
        );
    }
    assert_eq!(probe::presence_failure(true), None);
    assert_eq!(probe::presence_failure(false), Some(probe::FAILED_NO_TPM));
    assert_ne!(probe::FAILED_NO_TPM, probe::FAILED_PROTOCOL);
}

#[test]
fn the_attempts_wait_between_them_and_the_wait_is_bounded() {
    let mut m = Model::new(1, Mode::Rc(0x101));
    assert_eq!(
        probe::identity_seed(&mut m, &mut |_| {}),
        Err(probe::FAILED_COMMAND)
    );
    assert_eq!(m.pauses, [probe::PAUSE_MS; probe::ATTEMPTS - 1]);
    let mut m = Model::new(1, Mode::Rc(0x101));
    assert_eq!(probe::random_bytes(&mut m, &mut |_| {}), None);
    assert_eq!(m.pauses.len(), probe::ATTEMPTS - 1);
    // A first try that works waits not at all.
    let mut m = Model::new(1, Mode::Good);
    probe::identity_seed(&mut m, &mut |_| {}).unwrap();
    assert!(m.pauses.is_empty());
    // The bound the loader's whole wait has: both calls failing.
    assert_eq!(probe::MAX_WAIT_MS, 400);
}
