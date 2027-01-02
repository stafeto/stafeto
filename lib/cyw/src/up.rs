// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! What follows the start of the firmware, up to a radio that is on: the events that are asked
//! for, the table of countries, the country of the owner and its read back, and "up". With no
//! country the radio stays off: [`up`] has no path to "up" past a country the firmware did not
//! take. The order and the layouts are facts of the sources named in `NOTICE`.

use crate::command::{PIECE, Request, Variable};
use crate::{event, le16, le32};

/// The bytes of the version of the firmware that are kept.
const VERSION: usize = 128;

/// A country of the owner's choice, two capital letters of ISO 3166.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Country([u8; 2]);

impl Country {
    pub fn new(code: &[u8]) -> Option<Country> {
        match *code {
            [a, b] if a.is_ascii_uppercase() && b.is_ascii_uppercase() => Some(Country([a, b])),
            _ => None,
        }
    }

    /// The value of the variable `country`: the code in the beacon, the revision of the table
    /// (any) and the code of the table.
    fn value(self) -> [u8; 12] {
        let [a, b] = self.0;
        [a, b, 0, 0, 0xff, 0xff, 0xff, 0xff, a, b, 0, 0]
    }
}

/// What the firmware reads back as its country: the code in the beacon, the code of the table
/// and its revision. The bytes are the firmware's, so only printable ones are told.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ReadBack {
    pub beacon: [u8; 2],
    pub table: [u8; 2],
    pub revision: i32,
}

impl ReadBack {
    fn parse(value: &[u8; 12]) -> ReadBack {
        ReadBack {
            beacon: [value[0], value[1]],
            table: [value[8], value[9]],
            revision: le32(value, 4) as i32,
        }
    }

    fn is(&self, country: Country) -> bool {
        self.beacon == country.0 && self.table == country.0
    }
}

impl core::fmt::Display for ReadBack {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let shown =
            |code: [u8; 2]| code.map(|b| char::from(if b.is_ascii_graphic() { b } else { b'?' }));
        let [a, b] = shown(self.beacon);
        let [c, d] = shown(self.table);
        let revision = self.revision;
        write!(f, "beacon {a}{b}, table {c}{d}, revision {revision}")
    }
}

impl core::fmt::Debug for ReadBack {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Display::fmt(self, f)
    }
}

/// The commands as the driver sends them, one at a time.
pub trait Commands {
    type Error;

    /// Sends `request` and waits for its answer. The data of the answer goes to `answer`, and
    /// its length comes back, or the status with which the firmware refused.
    fn command(
        &mut self,
        request: Request<'_>,
        answer: &mut [u8],
    ) -> Result<Result<usize, i32>, Self::Error>;
}

/// The command that ended the way up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Version,
    Events,
    Countries,
    CountriesStatus,
    Country,
    CountryRead,
    Up,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure<E> {
    Link(E),
    /// The firmware refused a command with this status.
    Refused(Step, i32),
    /// The table of countries is empty.
    NoTable,
    /// The load of the table ended with this nonzero status.
    Table(u32),
    /// The firmware reads back another country than was set.
    OtherCountry(ReadBack),
    /// The firmware answers the read of the form of a scan's request with this version. Only
    /// the first form is sent by this driver, which a firmware tells by refusing the read.
    ScanForm(u16),
}

/// What the start of the radio found.
pub struct Up {
    /// The version of the firmware as it tells it, text with zeros after it.
    pub version: [u8; VERSION],
    /// The country as the firmware read it back.
    pub country: Option<ReadBack>,
}

fn ask<C: Commands>(
    commands: &mut C,
    step: Step,
    request: Request<'_>,
    answer: &mut [u8],
) -> Result<usize, Failure<C::Error>> {
    commands
        .command(request, answer)
        .map_err(Failure::Link)?
        .map_err(|status| Failure::Refused(step, status))
}

/// Reads the country and holds it against `country`: the codes in the beacon and of the table.
pub fn country_read<C: Commands>(
    commands: &mut C,
    country: Country,
) -> Result<ReadBack, Failure<C::Error>> {
    let mut value = [0; 12];
    let len = ask(
        commands,
        Step::CountryRead,
        Request::Get(Variable::Country),
        &mut value,
    )?;
    let read = ReadBack::parse(&value);
    if len < 12 || !read.is(country) {
        return Err(Failure::OtherCountry(read));
    }
    Ok(read)
}

/// The version of the scan's request that the answer to the read of `scan_ver` tells: the third
/// word of its six bytes (a version and a length stand before it), or the first where the third
/// is zero, as a firmware that answers with one number.
fn scan_form(answer: &[u8; 6]) -> u16 {
    let major = le16(answer, 4);
    if major != 0 { major } else { le16(answer, 0) }
}

/// Brings the radio up in `country` with the table `countries`. The radio is on after `Ok`
/// alone: after a failure no "up" was sent, but for a refused "up" itself.
pub fn up<C: Commands>(
    commands: &mut C,
    countries: &[u8],
    country: Country,
) -> Result<Up, Failure<C::Error>> {
    let mut version = [0; VERSION];
    ask(
        commands,
        Step::Version,
        Request::Get(Variable::Version),
        &mut version,
    )?;
    let mask = event::mask();
    ask(
        commands,
        Step::Events,
        Request::Set(Variable::EventMask, &mask),
        &mut [],
    )?;
    if countries.is_empty() {
        return Err(Failure::NoTable);
    }
    let pieces = countries.len().div_ceil(PIECE);
    for (number, piece) in countries.chunks(PIECE).enumerate() {
        let request = Request::Countries {
            piece,
            first: number == 0,
            last: number + 1 == pieces,
        };
        ask(commands, Step::Countries, request, &mut [])?;
    }
    let mut status = [0; 4];
    ask(
        commands,
        Step::CountriesStatus,
        Request::Get(Variable::CountriesStatus),
        &mut status,
    )?;
    if le32(&status, 0) != 0 {
        return Err(Failure::Table(le32(&status, 0)));
    }
    let mut read = None;
    if !cfg!(feature = "break-no-country") {
        let value = country.value();
        ask(
            commands,
            Step::Country,
            Request::Set(Variable::Country, &value),
            &mut [],
        )?;
        read = Some(country_read(commands, country)?);
    }
    // A firmware that knows one form only refuses this read. Any answer names a form this
    // driver has not been seen to need, and the radio stays off until it is looked at.
    let mut form = [0; 6];
    let answered = commands
        .command(Request::Get(Variable::ScanVersion), &mut form)
        .map_err(Failure::Link)?
        .is_ok();
    if answered && !cfg!(feature = "break-cyw-scan-form") {
        return Err(Failure::ScanForm(scan_form(&form)));
    }
    ask(commands, Step::Up, Request::Up, &mut [])?;
    Ok(Up {
        version,
        country: read,
    })
}

#[cfg(test)]
#[path = "up_tests.rs"]
mod tests;
