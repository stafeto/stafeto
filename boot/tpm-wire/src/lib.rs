// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! TPM 2.0 on the wire, for the probe build of the EFI loader: the few commands the probe sends
//! (TPM 2.0 Library Part 3), and the parsing of every answer with a bound on every size and
//! count the TPM names. A TPM is a device, and a faulty or hostile answer is input: nothing here
//! indexes a slice with a number the answer gave before comparing it with what is left, and
//! every failure is a `WireError`, never a panic.
//!
//! All TPM structures are big endian. A command is a header (tag, size, command code), the
//! handles, for a command with sessions the size of the authorization area and the area, then
//! the parameters. An answer is a header (tag, size, response code) and, on success, the
//! handles, for tag `ST_SESSIONS` the size of the parameters, the parameters and the
//! authorization area.

#![no_std]

pub mod derive;
pub mod probe;

#[cfg(test)]
mod tests;

/// The bytes of a command or answer header: tag (2), size (4), code (4).
pub const HEADER: usize = 10;
/// The largest answer the probe takes. The loader's buffer has this size.
pub const MAX_RESPONSE: usize = 2048;
/// The largest command the probe builds (the biggest, `CreatePrimary`, has 57 bytes).
pub const MAX_COMMAND: usize = 128;

pub const ST_NO_SESSIONS: u16 = 0x8001;
pub const ST_SESSIONS: u16 = 0x8002;

pub const CC_CREATE_PRIMARY: u32 = 0x0000_0131;
pub const CC_HMAC: u32 = 0x0000_0155;
pub const CC_FLUSH_CONTEXT: u32 = 0x0000_0165;
pub const CC_GET_CAPABILITY: u32 = 0x0000_017A;
pub const CC_GET_RANDOM: u32 = 0x0000_017B;
pub const CC_READ_CLOCK: u32 = 0x0000_0181;
/// The first command code `TPM_CAP_COMMANDS` lists.
pub const CC_FIRST: u32 = 0x0000_011F;

pub const CAP_COMMANDS: u32 = 0x0000_0002;
pub const CAP_TPM_PROPERTIES: u32 = 0x0000_0006;
pub const PT_FAMILY_INDICATOR: u32 = 0x0000_0100;
pub const PT_LEVEL: u32 = 0x0000_0101;
pub const PT_REVISION: u32 = 0x0000_0102;
pub const PT_MANUFACTURER: u32 = 0x0000_0105;

pub const RH_OWNER: u32 = 0x4000_0001;
pub const RS_PW: u32 = 0x4000_0009;
pub const ALG_KEYEDHASH: u16 = 0x0008;
pub const ALG_SHA256: u16 = 0x000B;
pub const ALG_HMAC: u16 = 0x0005;

/// A transient object handle is `0x80xxxxxx` (Part 2, table "TPM_HT").
const HT_TRANSIENT: u32 = 0x80;

/// Why an answer or a command is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// Fewer bytes than the structure needs.
    Truncated,
    /// The size field of the header is under 10 or over the bytes received.
    BadSize,
    /// A tag that is neither `ST_NO_SESSIONS` nor `ST_SESSIONS`, or not the one expected.
    BadTag,
    /// A count or a length larger than the room it names.
    Count,
    /// A field with a value the probe does not accept (the capability, the handle).
    Value,
    /// A command that does not fit `MAX_COMMAND`.
    Overflow,
}

impl core::fmt::Display for WireError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            WireError::Truncated => "answer truncated",
            WireError::BadSize => "size field of the header is wrong",
            WireError::BadTag => "unexpected tag",
            WireError::Count => "a count or length exceeds the answer",
            WireError::Value => "unexpected value",
            WireError::Overflow => "command too long",
        })
    }
}

/// A cursor over the bytes of an answer. Every read checks what is left first.
#[derive(Clone, Copy)]
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Reader { rest: bytes }
    }

    pub fn remaining(&self) -> usize {
        self.rest.len()
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        if n > self.rest.len() {
            return Err(WireError::Truncated);
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    pub fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16, WireError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn u32(&mut self) -> Result<u32, WireError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// A `TPM2B`: a 16-bit size and that many bytes.
    pub fn tpm2b(&mut self) -> Result<&'a [u8], WireError> {
        let n = self.u16()? as usize;
        self.take(n)
    }
}

/// A command under construction in a fixed buffer. A write past the end sets a flag that
/// `finish` reports.
pub struct Writer {
    buf: [u8; MAX_COMMAND],
    len: usize,
    over: bool,
}

impl Writer {
    /// A command with `tag` and `code`; the size field is filled by `finish`.
    pub fn new(tag: u16, code: u32) -> Self {
        let mut w = Writer {
            buf: [0; MAX_COMMAND],
            len: 0,
            over: false,
        };
        w.u16(tag);
        w.u32(0);
        w.u32(code);
        w
    }

    pub fn bytes(&mut self, b: &[u8]) {
        if self.len + b.len() > MAX_COMMAND {
            self.over = true;
            return;
        }
        self.buf[self.len..self.len + b.len()].copy_from_slice(b);
        self.len += b.len();
    }

    pub fn u8(&mut self, v: u8) {
        self.bytes(&[v]);
    }

    pub fn u16(&mut self, v: u16) {
        self.bytes(&v.to_be_bytes());
    }

    pub fn u32(&mut self, v: u32) {
        self.bytes(&v.to_be_bytes());
    }

    pub fn tpm2b(&mut self, b: &[u8]) {
        match u16::try_from(b.len()) {
            Ok(n) => {
                self.u16(n);
                self.bytes(b);
            }
            Err(_) => self.over = true,
        }
    }

    /// The command with its size field.
    pub fn finish(&mut self) -> Result<&[u8], WireError> {
        if self.over {
            return Err(WireError::Overflow);
        }
        let size = self.len as u32;
        self.buf[2..6].copy_from_slice(&size.to_be_bytes());
        Ok(&self.buf[..self.len])
    }
}

/// The authorization area of a password session with an empty password: the handle
/// `TPM_RS_PW`, an empty nonce, no attributes, an empty password. Preceded by its size.
fn password_area(w: &mut Writer) {
    w.u32(9);
    w.u32(RS_PW);
    w.u16(0);
    w.u8(0);
    w.u16(0);
}

/// `TPM2_GetCapability(capability, property, count)`.
pub fn get_capability(capability: u32, property: u32, count: u32) -> Result<Writer, WireError> {
    let mut w = Writer::new(ST_NO_SESSIONS, CC_GET_CAPABILITY);
    w.u32(capability);
    w.u32(property);
    w.u32(count);
    w.finish()?;
    Ok(w)
}

/// `TPM2_GetRandom(bytes)`.
pub fn get_random(bytes: u16) -> Result<Writer, WireError> {
    let mut w = Writer::new(ST_NO_SESSIONS, CC_GET_RANDOM);
    w.u16(bytes);
    w.finish()?;
    Ok(w)
}

/// `TPM2_ReadClock`.
pub fn read_clock() -> Result<Writer, WireError> {
    let mut w = Writer::new(ST_NO_SESSIONS, CC_READ_CLOCK);
    w.finish()?;
    Ok(w)
}

/// `TPM2_CreatePrimary` in the owner hierarchy with a fixed template: a keyed-hash object
/// (HMAC with SHA-256), attributes fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth,
/// noDA and sign, an empty policy, an empty unique field, and empty user auth and data. By
/// TPM 2.0 Part 1 (the primary seed and the template give the object) the same TPM and the
/// same template give the same key.
pub fn create_primary_hmac() -> Result<Writer, WireError> {
    let mut w = Writer::new(ST_SESSIONS, CC_CREATE_PRIMARY);
    w.u32(RH_OWNER);
    password_area(&mut w);
    // inSensitive: TPM2B_SENSITIVE_CREATE of an empty userAuth and an empty data.
    w.u16(4);
    w.u16(0);
    w.u16(0);
    // inPublic: TPM2B_PUBLIC of the 16 bytes of the template.
    w.u16(16);
    w.u16(ALG_KEYEDHASH);
    w.u16(ALG_SHA256);
    w.u32(0x0004_0472);
    w.u16(0); // authPolicy
    w.u16(ALG_HMAC); // scheme
    w.u16(ALG_SHA256); // hash of the scheme
    w.u16(0); // unique
    // outsideInfo, and no PCRs in creationPCR.
    w.u16(0);
    w.u32(0);
    w.finish()?;
    Ok(w)
}

/// `TPM2_HMAC(handle, data, SHA-256)`.
pub fn hmac(handle: u32, data: &[u8]) -> Result<Writer, WireError> {
    let mut w = Writer::new(ST_SESSIONS, CC_HMAC);
    w.u32(handle);
    password_area(&mut w);
    w.tpm2b(data);
    w.u16(ALG_SHA256);
    w.finish()?;
    Ok(w)
}

/// `TPM2_FlushContext(handle)`.
pub fn flush_context(handle: u32) -> Result<Writer, WireError> {
    let mut w = Writer::new(ST_NO_SESSIONS, CC_FLUSH_CONTEXT);
    w.u32(handle);
    w.finish()?;
    Ok(w)
}

/// The header of an answer and the bytes after it.
#[derive(Clone, Copy, Debug)]
pub struct Response<'a> {
    pub tag: u16,
    pub code: u32,
    pub body: &'a [u8],
}

/// Checks the header of the answer in `buf` (the whole output buffer, of which the TPM filled
/// the first `size` bytes): at least 10 bytes, a known tag, a size from 10 to `buf.len()`.
pub fn parse_response(buf: &[u8]) -> Result<Response<'_>, WireError> {
    let mut r = Reader::new(buf);
    let tag = r.u16()?;
    let size = r.u32()? as usize;
    let code = r.u32()?;
    if tag != ST_NO_SESSIONS && tag != ST_SESSIONS {
        return Err(WireError::BadTag);
    }
    if size < HEADER || size > buf.len() {
        return Err(WireError::BadSize);
    }
    Ok(Response {
        tag,
        code,
        body: &buf[HEADER..size],
    })
}

impl<'a> Response<'a> {
    /// The parameters of a successful answer after `handles` handles: for tag `ST_SESSIONS`
    /// the bytes `parameterSize` names (checked against what is left), otherwise all that
    /// follows the handles.
    pub fn params(&self, handles: usize) -> Result<&'a [u8], WireError> {
        let mut r = Reader::new(self.body);
        r.take(handles.checked_mul(4).ok_or(WireError::Count)?)?;
        if self.tag == ST_SESSIONS {
            let n = r.u32()? as usize;
            r.take(n)
        } else {
            r.take(r.remaining())
        }
    }

    /// The handle a `CreatePrimary` answer names: a transient object handle.
    pub fn handle(&self) -> Result<u32, WireError> {
        let handle = Reader::new(self.body).u32()?;
        if handle >> 24 != HT_TRANSIENT {
            return Err(WireError::Value);
        }
        Ok(handle)
    }
}

/// The pairs of an answer to `GetCapability(TPM_CAP_TPM_PROPERTIES)` into `out`; the number
/// of pairs. More pairs than `out` holds, or more than the answer holds, is `Count`.
pub fn parse_properties(params: &[u8], out: &mut [(u32, u32)]) -> Result<usize, WireError> {
    let mut r = Reader::new(params);
    let _more = r.u8()?;
    if r.u32()? != CAP_TPM_PROPERTIES {
        return Err(WireError::Value);
    }
    let count = r.u32()? as usize;
    if count > out.len() || count > r.remaining() / 8 {
        return Err(WireError::Count);
    }
    for slot in out.iter_mut().take(count) {
        *slot = (r.u32()?, r.u32()?);
    }
    Ok(count)
}

/// The command codes of an answer to `GetCapability(TPM_CAP_COMMANDS)` into `out` (each
/// attribute word reduced to its command index, the low 16 bits), and whether the TPM has
/// more. More entries than `out` holds, or than the answer holds, is `Count`.
pub fn parse_commands(params: &[u8], out: &mut [u16]) -> Result<(usize, bool), WireError> {
    let mut r = Reader::new(params);
    let more = r.u8()? != 0;
    if r.u32()? != CAP_COMMANDS {
        return Err(WireError::Value);
    }
    let count = r.u32()? as usize;
    if count > out.len() || count > r.remaining() / 4 {
        return Err(WireError::Count);
    }
    for slot in out.iter_mut().take(count) {
        *slot = (r.u32()? & 0xFFFF) as u16;
    }
    Ok((count, more))
}

/// The `TPM2B_DIGEST` of a `GetRandom` or `HMAC` answer, at most `max` bytes.
pub fn parse_digest(params: &[u8], max: usize) -> Result<&[u8], WireError> {
    let bytes = Reader::new(params).tpm2b()?;
    if bytes.len() > max {
        return Err(WireError::Count);
    }
    Ok(bytes)
}

/// The reset count and the restart count of an answer to `TPM2_ReadClock` (a `TPMS_TIME_INFO`:
/// time 8 bytes, clock 8, reset count 4, restart count 4, safe 1). The reset count grows with
/// every `TPM2_Startup(CLEAR)` of the same TPM state, so it tells a TPM that lived through a
/// reboot from a new one.
pub fn parse_clock(params: &[u8]) -> Result<(u32, u32), WireError> {
    let mut r = Reader::new(params);
    r.take(16)?;
    let reset = r.u32()?;
    let restart = r.u32()?;
    r.u8()?;
    Ok((reset, restart))
}
