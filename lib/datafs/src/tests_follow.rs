// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The tests of following a disk service that was started again (`follow`).

use crate::follow::*;

/// A disk service that ends at `ends` sends to come, and whose new instances show `disk`.
struct Fake {
    now: u64,
    ends: u32,
    connects: u32,
    sends: u32,
    /// The sends that reached an instance.
    written: u32,
    /// How many connections find the instance that ended, and whether any connection is refused.
    stale: u32,
    refused: bool,
    /// How long a pause keeps the thread away on top of its own time.
    starved: u64,
    disk: Identity,
}

fn disk() -> Identity {
    let mut name = [0; NAME_BYTES];
    name[..5].copy_from_slice(b"disk0");
    Identity {
        sectors: 1 << 17,
        block: 512,
        flags: 1,
        name,
        table: [7; TABLE_BYTES],
    }
}

fn fake(ends: u32) -> Fake {
    Fake {
        now: 0,
        ends,
        connects: 0,
        sends: 0,
        written: 0,
        stale: 0,
        refused: false,
        starved: 0,
        disk: disk(),
    }
}

impl Link for Fake {
    fn now_ns(&self) -> u64 {
        self.now
    }

    fn connect(&mut self) -> Result<Identity, Connect> {
        self.connects += 1;
        self.now += 1_000_000;
        if self.refused {
            return Err(Connect::Refused);
        }
        if self.stale > 0 {
            self.stale -= 1;
            return Err(Connect::Gone);
        }
        Ok(self.disk)
    }

    fn pause(&mut self) {
        self.now += 20_000_000 + self.starved;
    }
}

fn send(f: &mut Fake) -> Result<(), Fault> {
    f.sends += 1;
    assert!(f.sends < 100, "a request sent again without a bound");
    if f.ends > 0 {
        f.ends -= 1;
        return Err(Fault::Gone);
    }
    f.written += 1;
    Ok(())
}

#[test]
fn a_request_whose_service_ended_is_sent_to_the_new_instance() {
    let mut f = fake(1);
    f.stale = 2;
    assert_eq!(request(&mut f, Some(&disk()), send), Ok(()));
    assert_eq!(
        (f.sends, f.connects, f.written),
        (2, 3, 1),
        "the request went again once"
    );
}

#[test]
fn a_disk_with_another_name_table_or_size_gets_no_request() {
    let others: [fn(&mut Identity); 6] = [
        |d| d.name[0] = b'x',
        |d| d.name = [0; NAME_BYTES],
        |d| d.table[512] ^= 1,
        |d| d.sectors += 1,
        |d| d.block = 4096,
        |d| d.flags = 0,
    ];
    for (i, other) in others.into_iter().enumerate() {
        let mut f = fake(1);
        other(&mut f.disk);
        let done = request(&mut f, Some(&disk()), send);
        assert_eq!(f.written, 0, "case {i}: another disk was written");
        assert_eq!(done, Err(End::Lost(Lost::OtherDisk)), "case {i}");
    }
    // A disk that gave no name is known by the rest.
    let mut unnamed = disk();
    unnamed.name = [0; NAME_BYTES];
    let mut f = fake(1);
    assert_eq!(request(&mut f, Some(&unnamed), send), Ok(()));
}

#[test]
fn a_service_that_keeps_ending_ends_in_a_lost_device() {
    let mut f = fake(u32::MAX);
    assert_eq!(
        request(&mut f, Some(&disk()), send),
        Err(End::Lost(Lost::Repeats))
    );
    assert_eq!(
        f.sends,
        1 + REPEATS,
        "the request was sent {} times",
        f.sends
    );
}

#[test]
fn a_service_that_does_not_come_back_is_given_up_in_time() {
    let mut f = fake(1);
    f.stale = u32::MAX;
    assert_eq!(
        request(&mut f, Some(&disk()), send),
        Err(End::Lost(Lost::Time))
    );
    assert!(f.now >= LIMIT_NS && f.now < LIMIT_NS + 100_000_000);
    let mut f = fake(1);
    f.refused = true;
    assert_eq!(
        request(&mut f, Some(&disk()), send),
        Err(End::Lost(Lost::Refused))
    );
}

#[test]
fn an_error_of_the_service_and_a_volume_not_yet_open_are_not_followed() {
    let mut f = fake(0);
    assert_eq!(
        request(&mut f, Some(&disk()), |_| Err(Fault::Failed)),
        Err(End::Failed)
    );
    assert_eq!(f.connects, 0);
    let mut f = fake(1);
    assert_eq!(request(&mut f, None, send), Err(End::Lost(Lost::Refused)));
    assert_eq!(f.connects, 0);
}

/// Busy programs keep the thread off the CPU for longer than the limit while the service starts
/// again: the first look after that finds it.
#[test]
fn a_thread_kept_off_the_cpu_past_the_limit_finds_the_new_instance() {
    let mut f = fake(1);
    f.stale = 1;
    f.starved = 3 * LIMIT_NS;
    let done = request(&mut f, Some(&disk()), send);
    assert_eq!(done, Ok(()), "a starved thread lost the disk");
    assert_eq!(f.written, 1);
}
