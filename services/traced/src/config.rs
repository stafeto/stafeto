// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `/etc/otel.conf`: one directive a line, `#` starts a comment.
//!
//! ```text
//! collector 10.0.2.2:4318
//! service stafeto-qemu
//! sample 100
//! ```
//!
//! `relay on` (a directive of its own beside `collector`) hands the batches to `cwrelay` through the channel init
//! gives both programs (`proto_init::relay`): TLS and the credentials of AWS live in `cwrelay`,
//! and the data go to CloudWatch when its user data opts in. `collector` and `relay` exclude each
//! other.
//!
//! `collector` takes an IPv4 address and a port (no name resolution in this step). Without it the
//! program sends nothing. `service` is the `service.name` of the resource (default `stafeto`).
//! `sample N` keeps one call in N (default 100, 1 keeps all). A line the parser does not know
//! rejects the file: an operator who mistyped a directive gets no export, and no export
//! goes to an address they did not write.

use alloc::string::String;

pub const DEFAULT_SERVICE: &str = "stafeto";
pub const DEFAULT_SAMPLE: u32 = 100;
pub const MAX_SAMPLE: u32 = 1_000_000;
pub const MAX_SERVICE: usize = 64;
/// The longest file the program reads.
pub const MAX_FILE: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Collector {
    pub address: [u8; 4],
    pub port: u16,
}

impl Collector {
    /// The `Host` header value and the text of the address, as the operator wrote them.
    pub fn host(&self) -> String {
        let a = self.address;
        alloc::format!("{}.{}.{}.{}:{}", a[0], a[1], a[2], a[3], self.port)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub collector: Option<Collector>,
    /// Send through the channel to `cwrelay` and not to a collector.
    pub relay: bool,
    pub service: String,
    pub sample: u32,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            collector: None,
            relay: false,
            service: String::from(DEFAULT_SERVICE),
            sample: DEFAULT_SAMPLE,
        }
    }
}

/// The number of the first line that is wrong, from 1.
#[derive(Debug, PartialEq, Eq)]
pub struct Error(pub usize);

fn address(text: &str) -> Option<Collector> {
    let (host, port) = text.rsplit_once(':')?;
    let mut address = [0u8; 4];
    let mut parts = host.split('.');
    for byte in &mut address {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        *byte = part.parse().ok()?;
    }
    if parts.next().is_some() || port.is_empty() || !port.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port.parse().ok().filter(|&p| p != 0)?;
    Some(Collector { address, port })
}

fn service_name(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_SERVICE
        && text
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

pub fn parse(text: &str) -> Result<Config, Error> {
    let mut config = Config::default();
    let (mut seen_collector, mut seen_service, mut seen_sample) = (false, false, false);
    let (mut collector_line, mut relay_line) = (0, 0);
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut words = line.split_ascii_whitespace();
        let (Some(key), Some(value), None) = (words.next(), words.next(), words.next()) else {
            return Err(Error(number));
        };
        match key {
            "collector" if !seen_collector => {
                config.collector = Some(address(value).ok_or(Error(number))?);
                seen_collector = true;
                collector_line = number;
            }
            "relay" if relay_line == 0 && value == "on" => {
                config.relay = true;
                relay_line = number;
            }
            "service" if !seen_service && service_name(value) => {
                config.service = String::from(value);
                seen_service = true;
            }
            "sample" if !seen_sample => {
                config.sample = value
                    .parse()
                    .ok()
                    .filter(|n| (1..=MAX_SAMPLE).contains(n))
                    .ok_or(Error(number))?;
                seen_sample = true;
            }
            _ => return Err(Error(number)),
        }
    }
    if config.relay && config.collector.is_some() {
        return Err(Error(collector_line.max(relay_line)));
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_on_replaces_the_collector_and_excludes_it() {
        let c = parse("relay on\nservice x\n").unwrap();
        assert!(c.relay && c.collector.is_none());
        assert_eq!(parse("collector 10.0.2.2:4318\nrelay on\n"), Err(Error(2)));
        assert_eq!(parse("relay on\ncollector 10.0.2.2:4318\n"), Err(Error(2)));
        assert_eq!(parse("relay off\n"), Err(Error(1)));
        assert_eq!(parse("relay on\nrelay on\n"), Err(Error(2)));
        assert!(!parse("service x\n").unwrap().relay);
    }

    #[test]
    fn the_three_directives() {
        let c = parse("# a comment\ncollector 10.0.2.2:4318 # here\n\nservice qemu-1\nsample 7\n")
            .unwrap();
        assert_eq!(
            c.collector,
            Some(Collector {
                address: [10, 0, 2, 2],
                port: 4318
            })
        );
        assert_eq!(c.collector.unwrap().host(), "10.0.2.2:4318");
        assert_eq!((c.service.as_str(), c.sample), ("qemu-1", 7));
    }

    #[test]
    fn no_collector_means_no_export() {
        assert_eq!(parse("").unwrap(), Config::default());
        assert_eq!(parse("service x\n").unwrap().collector, None);
    }

    #[test]
    fn a_wrong_line_rejects_the_file_and_names_the_line() {
        for (text, line) in [
            ("collector 10.0.2.2\n", 1),
            ("service a\ncollector 10.0.2.256:1\n", 2),
            ("collector 10.0.2.2:0\n", 1),
            ("collector example.org:4318\n", 1),
            ("collector 1.2.3.4:4318 extra\n", 1),
            ("collector 1.2.3.4:4318\ncollector 1.2.3.5:4318\n", 2),
            ("service has space\n", 1),
            ("service\n", 1),
            ("sample 0\n", 1),
            ("sample 1000001\n", 1),
            ("sample -1\n", 1),
            ("tls on\n", 1),
            ("service \u{fffd}\n", 1),
        ] {
            assert_eq!(parse(text), Err(Error(line)), "{text:?}");
        }
        assert_eq!(
            parse(&alloc::format!("service {}\n", "a".repeat(65))),
            Err(Error(1))
        );
    }
}
