// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

use super::*;

/// A firmware that takes the commands of the way up and remembers them.
#[derive(Default)]
struct Model {
    names: Vec<&'static str>,
    table: Vec<u8>,
    loaded: bool,
    country: Option<[u8; 12]>,
    up: bool,
    /// The status of the load of the table.
    table_status: u32,
    /// The country that is read back whatever was set.
    keeps: Option<[u8; 12]>,
    refuse: Option<&'static str>,
    /// The six bytes the read of the form of the scan is answered with; refused without.
    scan_version: Option<[u8; 6]>,
}

impl Commands for Model {
    type Error = ();

    fn command(
        &mut self,
        request: Request<'_>,
        answer: &mut [u8],
    ) -> Result<Result<usize, i32>, ()> {
        let name = match request {
            Request::Up => "up",
            Request::Down => "down",
            Request::PassiveOnly => "passive",
            Request::Get(v) => v.name(),
            Request::Set(v, _) => v.name(),
            Request::Countries { .. } => "clmload",
            Request::Scan { .. } => "escan",
        };
        self.names.push(name);
        assert!(request.build().is_some(), "a request that is not built");
        if self.refuse == Some(name) {
            return Ok(Err(-23));
        }
        let mut give = |bytes: &[u8]| {
            answer[..bytes.len()].copy_from_slice(bytes);
            Ok(Ok(bytes.len()))
        };
        match request {
            Request::Get(Variable::Version) => give(b"made up 1.0\0"),
            Request::Get(Variable::CountriesStatus) => give(&self.table_status.to_le_bytes()),
            Request::Get(Variable::Country) => give(&self.keeps.or(self.country).unwrap()),
            Request::Get(Variable::ScanVersion) => match self.scan_version {
                Some(version) => give(&version),
                None => Ok(Err(-23)),
            },
            Request::Set(Variable::Country, value) => {
                assert!(self.loaded, "the country before the table");
                self.country = Some(value.try_into().unwrap());
                Ok(Ok(0))
            }
            Request::Countries { piece, first, last } => {
                assert_eq!(first, self.table.is_empty(), "the first piece");
                assert!(!self.loaded, "a piece after the last");
                self.table.extend_from_slice(piece);
                self.loaded = last;
                Ok(Ok(0))
            }
            Request::Up => {
                assert!(
                    self.country.is_some(),
                    "the radio was started without a country"
                );
                self.up = true;
                Ok(Ok(0))
            }
            _ => Ok(Ok(0)),
        }
    }
}

fn table() -> Vec<u8> {
    (0..2676u32).map(|i| i as u8).collect()
}

const DE: Country = Country(*b"DE");

#[test]
fn the_radio_starts_after_the_table_the_country_and_its_read_back() {
    let mut model = Model::default();
    let found = up(&mut model, &table(), DE).unwrap_or_else(|_| panic!("up"));
    assert!(model.up);
    assert_eq!(model.table, table());
    assert_eq!(
        model.country,
        Some([b'D', b'E', 0, 0, 255, 255, 255, 255, b'D', b'E', 0, 0])
    );
    assert_eq!(
        model.names,
        [
            "ver",
            "event_msgs",
            "clmload",
            "clmload",
            "clmload_status",
            "country",
            "country",
            "scan_ver",
            "up"
        ]
    );
    assert!(found.version.starts_with(b"made up 1.0\0"));
    let read = found.country.map(|read| format!("{read}"));
    assert_eq!(read.as_deref(), Some("beacon DE, table DE, revision -1"));
}

#[test]
fn an_answered_read_of_the_form_of_the_scan_stops_before_up() {
    // A structure with the major version 2, one with 1, and one number alone.
    for (answer, form) in [
        ([1, 0, 6, 0, 2, 0], 2),
        ([1, 0, 6, 0, 1, 0], 1),
        ([2, 0, 0, 0, 0, 0], 2),
    ] {
        let mut model = Model {
            scan_version: Some(answer),
            ..Model::default()
        };
        let found = up(&mut model, &table(), DE).map(|_| ());
        assert!(!model.up, "the radio was started past an answered form");
        assert_eq!(found, Err(Failure::ScanForm(form)));
    }
}

#[test]
fn a_failure_on_the_way_sends_no_up() {
    let other = [b'U', b'S', 0, 0, 0, 0, 0, 0, b'U', b'S', 0, 0];
    let read = ReadBack {
        beacon: *b"US",
        table: *b"US",
        revision: 0,
    };
    let rows: [(Model, Failure<()>); 6] = [
        (
            Model {
                table_status: 5,
                ..Model::default()
            },
            Failure::Table(5),
        ),
        (
            Model {
                keeps: Some(other),
                ..Model::default()
            },
            Failure::OtherCountry(read),
        ),
        (
            Model {
                refuse: Some("country"),
                ..Model::default()
            },
            Failure::Refused(Step::Country, -23),
        ),
        (
            Model {
                refuse: Some("clmload"),
                ..Model::default()
            },
            Failure::Refused(Step::Countries, -23),
        ),
        (
            Model {
                refuse: Some("event_msgs"),
                ..Model::default()
            },
            Failure::Refused(Step::Events, -23),
        ),
        (
            Model {
                refuse: Some("ver"),
                ..Model::default()
            },
            Failure::Refused(Step::Version, -23),
        ),
    ];
    for (mut model, wanted) in rows {
        let found = up(&mut model, &table(), DE).map(|_| ());
        assert_eq!(found, Err(wanted));
        assert!(
            !model.up && !model.names.contains(&"up"),
            "{:?}",
            model.names
        );
    }
    let mut model = Model::default();
    assert_eq!(up(&mut model, &[], DE).map(|_| ()), Err(Failure::NoTable));
    assert!(!model.up);
}

#[test]
fn a_country_is_two_capital_letters() {
    assert_eq!(Country::new(b"DE"), Some(DE));
    for code in [&b""[..], b"D", b"de", b"00", b"DEU", b"D1"] {
        assert_eq!(Country::new(code), None, "{code:?}");
    }
}
