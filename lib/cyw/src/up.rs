// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! What follows the start of the firmware, up to a radio that is on: the events that are asked
//! for, the table of countries, the country of the owner and its read back, and "up". With no
//! country the radio stays off: [`up`] has no path to "up" past a country the firmware did not
//! take. The order and the layouts are facts of the sources named in `NOTICE`.

use crate::command::{PIECE, Request, Variable};
use crate::{event, le32};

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
    OtherCountry,
}

/// What the start of the radio found.
pub struct Up {
    /// The version of the firmware as it tells it, text with zeros after it.
    pub version: [u8; VERSION],
    /// The second form of the request of a scan.
    pub scan_v2: bool,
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
    if !cfg!(feature = "break-no-country") {
        let value = country.value();
        ask(
            commands,
            Step::Country,
            Request::Set(Variable::Country, &value),
            &mut [],
        )?;
        let mut read = [0; 12];
        let len = ask(
            commands,
            Step::CountryRead,
            Request::Get(Variable::Country),
            &mut read,
        )?;
        // The first code is the one in the beacon, the last the one of the table.
        if len < 12 || read[..2] != country.0 || read[8..10] != country.0 {
            return Err(Failure::OtherCountry);
        }
    }
    let mut form = [0; 4];
    let scan_v2 = commands
        .command(Request::Get(Variable::ScanVersion), &mut form)
        .map_err(Failure::Link)?
        .is_ok_and(|_| le32(&form, 0) != 0);
    ask(commands, Step::Up, Request::Up, &mut [])?;
    Ok(Up { version, scan_v2 })
}

#[cfg(test)]
#[path = "up_tests.rs"]
mod tests;
