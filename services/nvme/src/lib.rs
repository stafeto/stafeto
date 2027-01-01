// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the NVMe service decides apart from the controller and the calls: tested on the host.

#![no_std]

use proto_init::cache_debt;

#[cfg(test)]
mod model_tests;

/// Whether the service keeps its timer armed: while a command is out, and while the controller
/// is not up (a reset in place runs the bring-up again, one register access a step, and the
/// steps need the timer when no interrupt and no request comes).
pub const fn timer_wanted(inflight: u32, up: bool) -> bool {
    inflight > 0 || !up
}

/// Whether the service ends when the controller is down for good, for init to start it again. With
/// a volatile write cache it stays and answers IO: writes it had answered may be gone with the
/// controller, and a new instance would answer a FLUSH with success over that loss.
pub const fn exits_on_failure(vwc: bool) -> bool {
    !vwc || cfg!(feature = "break-nvme-exit-with-cache")
}

/// What a volatile write cache may owe the client (proto_blk, "a cache that may have been lost").
/// A reset of the controller that no confirmed shutdown came before may drop writes the device
/// had answered; the client is told by one FLUSH that answers IO. Writes to a disk with no
/// volatile cache owe nothing. A debt once made or carried stands whatever the controller says of
/// its cache later.
#[derive(Clone, Copy, Debug)]
pub struct Debt {
    vwc: bool,
    /// A write ended well since the last FLUSH that did.
    unflushed: bool,
    /// The next FLUSH answers IO.
    owed: bool,
    /// A FLUSH was answered IO for the debt and the client has sent nothing since: the answer
    /// may not have reached it, so the word still says the debt is owed.
    telling: bool,
    /// The losses so far, and their count when the last FLUSH went to the controller.
    losses: u32,
    sent: u32,
}

impl Debt {
    /// `left` is the word init seeded (`proto_init::cache_debt`): an earlier instance owed the
    /// error, or its cache was never committed.
    pub const fn new(vwc: bool, left: u32) -> Debt {
        Debt {
            vwc,
            unflushed: false,
            owed: left & cache_debt::OWED != 0
                && (vwc || !cfg!(feature = "break-nvme-carried-needs-cache")),
            telling: false,
            losses: 0,
            sent: 0,
        }
    }

    /// The controller says whether its cache is volatile, at each bring-up.
    pub fn cache(&mut self, vwc: bool) {
        if !cfg!(feature = "break-nvme-vwc-kept") {
            self.vwc = vwc;
        }
    }

    /// A WRITE ended well.
    pub fn written(&mut self) {
        self.unflushed |= self.vwc;
    }

    /// A FLUSH ended well.
    pub fn flushed(&mut self) {
        self.unflushed = false;
    }

    /// The controller is reset, or given up: what was not flushed may be gone.
    pub fn lost(&mut self) {
        if self.unflushed && !cfg!(feature = "break-nvme-reset-forgets") {
            self.unflushed = false;
            self.owed = true;
            self.losses = self.losses.wrapping_add(1);
        }
    }

    /// Whether this FLUSH answers IO, without going to the controller; true once at most for a
    /// loss.
    pub fn take(&mut self) -> bool {
        let owed = core::mem::replace(&mut self.owed, false);
        self.telling(owed);
        owed
    }

    /// A FLUSH went to the controller.
    pub fn sent(&mut self) {
        self.sent = self.losses;
    }

    /// The client was told IO for the FLUSH that went: a reset that interrupted it is settled.
    /// A loss after that reset, of writes the FLUSH never covered, stays owed.
    pub fn told(&mut self) {
        if self.losses == self.sent.wrapping_add(1) && !cfg!(feature = "break-nvme-told-still-owed")
        {
            let owed = core::mem::replace(&mut self.owed, false);
            self.telling(owed);
        }
    }

    fn telling(&mut self, owed: bool) {
        self.telling |= owed && !cfg!(feature = "break-nvme-told-before-heard");
    }

    /// The client of the disk sent a request: it has the answer that told it. True when the word
    /// changed. A crash between the answer and this request tells the loss a second time.
    pub fn heard(&mut self) -> bool {
        core::mem::replace(&mut self.telling, false)
    }

    /// The word init reads once the instance ended (`proto_init::cache_debt`).
    pub const fn word(&self) -> u32 {
        let unflushed = if self.unflushed {
            cache_debt::UNFLUSHED
        } else {
            0
        };
        let owed = if self.owed || self.telling {
            cache_debt::OWED
        } else {
            0
        };
        unflushed | owed
    }
}

/// Where the physical addresses of the DMA objects end in the own arguments (two words); the
/// record's own bytes, which hold the identity wanted, follow.
pub const ADDRESS_BYTES: usize = 16;

/// The first byte of the identity wanted in the record's arguments: none, a serial number or the
/// name of the block device EBS gives.
pub const WANT_ANY: u8 = 0;
pub const WANT_SERIAL: u8 = 1;
pub const WANT_EBS_NAME: u8 = 2;

/// Where the serial number lies in Identify Controller, and the vendor specific bytes in which EBS
/// puts the name of the block device ("sdf" or "/dev/sdf", space or zero padded).
pub const SERIAL_AT: usize = 4;
pub const EBS_NAME_AT: usize = 3072;

/// The identity a volume must show before the service serves it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Want {
    /// The block device name EBS stores in Identify Controller bytes 3072..3104.
    EbsName([u8; 32]),
    /// The serial number, Identify Controller bytes 4..24 (QEMU: `serial=`).
    Serial([u8; 20]),
    /// No check: any controller is served.
    Any,
}

/// The bit of the kind byte by which init says it has a further function for this service: a
/// controller with another name then ends the service (`NOT_THIS_VOLUME`), with nothing written
/// to it. Without the bit such a controller is kept and every request is refused.
pub const MORE: u8 = 0x80;
/// The exit code of that end (`init::resolve::NOT_THIS_VOLUME`).
pub const NOT_THIS_VOLUME: u64 = 9;

/// Whether the own arguments carry `MORE`.
pub fn more(own: &[u8]) -> bool {
    own.get(ADDRESS_BYTES).is_some_and(|kind| kind & MORE != 0)
}

impl Want {
    /// The wanted identity from the own arguments of the service (the two addresses, then a kind
    /// byte and the value, zero padded). Absent bytes or kind 0 are `Any`. A kind that is not known,
    /// or a value longer than its field (it would be cut short and match a shorter name), is an
    /// empty serial, which nothing matches.
    pub fn parse(own: &[u8]) -> Want {
        let value = own.get(ADDRESS_BYTES + 1..).unwrap_or(&[]);
        // The padding of the value is zeros: the length is where the last byte that is none lies.
        let value = &value[..value.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1)];
        match own.get(ADDRESS_BYTES).map(|kind| kind & !MORE) {
            None | Some(WANT_ANY) => Want::Any,
            Some(WANT_SERIAL) if value.len() <= 20 => {
                let mut w = [0; 20];
                w[..value.len()].copy_from_slice(value);
                Want::Serial(w)
            }
            Some(WANT_EBS_NAME) if value.len() <= 32 => {
                let mut w = [0; 32];
                w[..value.len()].copy_from_slice(value);
                Want::EbsName(w)
            }
            Some(_) => Want::Serial([0; 20]),
        }
    }
}

/// The bytes of a field without the padding at its end (spaces and zeros).
fn trimmed(field: &[u8]) -> &[u8] {
    let end = field
        .iter()
        .rposition(|&b| b != b' ' && b != 0)
        .map_or(0, |i| i + 1);
    &field[..end]
}

/// The name of a block device without the leading `/dev/` and the padding.
fn device_name(field: &[u8]) -> &[u8] {
    let name = trimmed(field);
    name.strip_prefix(b"/dev/").unwrap_or(name)
}

/// Whether a volume with this serial number and this vendor specific name is the one wanted.
/// An empty value matches nothing.
pub fn matches(serial: &[u8; 20], vendor_name: &[u8; 32], want: &Want) -> bool {
    if cfg!(feature = "break-nvme-identity") {
        return true;
    }
    match want {
        Want::Any => true,
        Want::Serial(w) => {
            let w = trimmed(w);
            !w.is_empty() && trimmed(serial) == w
        }
        Want::EbsName(w) => {
            let w = device_name(w);
            !w.is_empty() && device_name(vendor_name) == w
        }
    }
}

/// `matches` over the 4096 bytes of Identify Controller.
pub fn identity(id: &[u8; 4096], want: &Want) -> bool {
    let mut serial = [0; 20];
    serial.copy_from_slice(&id[SERIAL_AT..SERIAL_AT + 20]);
    let mut name = [0; 32];
    name.copy_from_slice(&id[EBS_NAME_AT..EBS_NAME_AT + 32]);
    matches(&serial, &name, want)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ebs(name: &[u8], pad: u8) -> [u8; 4096] {
        let mut id = [0u8; 4096];
        id[EBS_NAME_AT..EBS_NAME_AT + 32].fill(pad);
        id[EBS_NAME_AT..EBS_NAME_AT + name.len()].copy_from_slice(name);
        id
    }

    fn want_name(name: &[u8]) -> Want {
        let mut w = [0; 32];
        w[..name.len()].copy_from_slice(name);
        Want::EbsName(w)
    }

    fn want_serial(name: &[u8]) -> Want {
        let mut w = [0; 20];
        w[..name.len()].copy_from_slice(name);
        Want::Serial(w)
    }

    #[test]
    fn the_data_volume_is_found_by_its_ebs_name() {
        let want = want_name(b"sdf");
        assert!(identity(&ebs(b"sdf", b' '), &want));
        assert!(identity(&ebs(b"sdf", 0), &want));
        assert!(identity(&ebs(b"/dev/sdf", b' '), &want));
        assert!(identity(&ebs(b"/dev/sdf", 0), &want));
    }

    #[test]
    fn both_spellings_of_the_wanted_name_are_the_same() {
        let want = want_name(b"/dev/sdf");
        assert!(identity(&ebs(b"sdf", 0), &want));
        assert!(identity(&ebs(b"/dev/sdf", b' '), &want));
    }

    #[test]
    fn the_root_volume_and_other_names_are_left_alone() {
        let want = want_name(b"sdf");
        assert!(!identity(&ebs(b"sda1", b' '), &want));
        assert!(!identity(&ebs(b"/dev/sda1", 0), &want));
        assert!(!identity(&ebs(b"xvda", b' '), &want));
        assert!(!identity(&ebs(b"sdfg", 0), &want));
        assert!(!identity(&ebs(b"sd", 0), &want));
    }

    #[test]
    fn a_blank_name_matches_nothing() {
        assert!(!identity(&ebs(b"", 0), &want_name(b"sdf")));
        assert!(!identity(&ebs(b"", b' '), &want_name(b"sdf")));
        assert!(!identity(&ebs(b"", 0), &want_name(b"")));
        assert!(!identity(&ebs(b"sdf", 0), &want_name(b"")));
    }

    #[test]
    fn the_serial_number_is_compared_whole() {
        let mut id = [0u8; 4096];
        id[SERIAL_AT..SERIAL_AT + 20].fill(b' ');
        id[SERIAL_AT..SERIAL_AT + 12].copy_from_slice(b"stafeto-data");
        assert!(identity(&id, &want_serial(b"stafeto-data")));
        assert!(!identity(&id, &want_serial(b"stafeto-esp")));
        assert!(!identity(&id, &want_serial(b"stafeto-dat")));
        assert!(!identity(&id, &want_serial(b"")));
        assert!(!identity(&[0; 4096], &want_serial(b"")));
    }

    #[test]
    fn any_serves_every_controller() {
        assert!(identity(&[0; 4096], &Want::Any));
    }

    #[test]
    fn the_arguments_say_what_is_wanted() {
        let mut own = [0u8; 16 + 1 + 3];
        own[16] = WANT_EBS_NAME;
        own[17..].copy_from_slice(b"sdf");
        assert_eq!(Want::parse(&own), want_name(b"sdf"));
        own[16] = WANT_SERIAL;
        assert_eq!(Want::parse(&own), want_serial(b"sdf"));
        assert_eq!(Want::parse(&own[..16]), Want::Any);
        assert_eq!(Want::parse(&[]), Want::Any);
        own[16] = 9;
        assert!(!identity(&[0; 4096], &Want::parse(&own)));
    }

    #[test]
    fn a_value_longer_than_its_field_is_refused() {
        let mut own = [b'a'; 16 + 1 + 40];
        own[16] = WANT_SERIAL;
        assert!(!identity(&[b'a'; 4096], &Want::parse(&own[..16 + 1 + 21])));
        assert_eq!(Want::parse(&own[..16 + 1 + 21]), Want::Serial([0; 20]));
        own[16] = WANT_EBS_NAME;
        assert_eq!(Want::parse(&own[..16 + 1 + 32]), want_name(&[b'a'; 32]));
        assert_eq!(Want::parse(&own[..16 + 1 + 33]), Want::Serial([0; 20]));
        // Padding of zeros past the field is no value.
        let mut own = [0u8; 16 + 1 + 40];
        own[16] = WANT_SERIAL;
        own[17..20].copy_from_slice(b"abc");
        assert_eq!(Want::parse(&own), want_serial(b"abc"));
    }

    #[test]
    fn serial_and_name_are_read_from_their_own_places() {
        let mut id = [0u8; 4096];
        id[SERIAL_AT..SERIAL_AT + 3].copy_from_slice(b"sdf");
        assert!(!identity(&id, &want_name(b"sdf")));
    }

    /// The bytes the measurement of a t4g.small gave (`nvme-map.txt` of the fixtures): the name of
    /// the block device, without `/dev/`, padded with spaces to 32 bytes.
    #[test]
    fn the_measured_names_of_ebs_pass_or_fail_the_data_volume_check() {
        let mut sdf = [0x20u8; 32];
        sdf[..3].copy_from_slice(&[0x73, 0x64, 0x66]);
        let mut xvda = [0x20u8; 32];
        xvda[..4].copy_from_slice(&[0x78, 0x76, 0x64, 0x61]);
        let mut id = [0u8; 4096];
        let mut want = [0u8; 32];
        want[..3].copy_from_slice(b"sdf");
        let want = Want::EbsName(want);
        id[EBS_NAME_AT..EBS_NAME_AT + 32].copy_from_slice(&sdf);
        assert!(identity(&id, &want));
        id[EBS_NAME_AT..EBS_NAME_AT + 32].copy_from_slice(&xvda);
        assert!(!identity(&id, &want));
        // The same through the arguments of the record: kind 2 and the name.
        let mut own = [0u8; ADDRESS_BYTES + 4];
        own[ADDRESS_BYTES..].copy_from_slice(b"\x02sdf");
        assert_eq!(Want::parse(&own), want);
    }

    use super::timer_wanted;

    #[test]
    fn the_timer_runs_while_a_command_is_out() {
        assert!(timer_wanted(1, true));
        assert!(timer_wanted(5, true));
    }

    #[test]
    fn the_timer_sleeps_when_the_controller_is_up_and_idle() {
        assert!(!timer_wanted(0, true));
    }

    #[test]
    fn after_a_reset_the_timer_runs_with_no_command_out() {
        // The reset ends every command in work, so none is out while the bring-up goes on.
        assert!(timer_wanted(0, false));
    }
}

#[cfg(test)]
mod exit_rule {
    #[test]
    fn a_service_with_a_volatile_cache_stays_when_its_controller_fails() {
        assert!(super::exits_on_failure(false));
        assert!(!super::exits_on_failure(true));
    }
}

#[cfg(test)]
mod debt {
    use super::*;
    use proto_init::cache_debt::{OWED, UNFLUSHED, carried};

    fn cached() -> Debt {
        Debt::new(true, 0)
    }

    #[test]
    fn a_reset_after_a_write_owes_one_flush_the_error() {
        let mut debt = cached();
        debt.written();
        assert_eq!(debt.word(), UNFLUSHED);
        debt.lost();
        assert_eq!(debt.word(), OWED);
        assert!(debt.take(), "the loss is not told");
        assert!(!debt.take(), "the loss is told twice");
        assert!(debt.heard());
        assert_eq!(debt.word(), 0);
    }

    #[test]
    fn a_reset_with_nothing_unflushed_owes_nothing() {
        let mut debt = cached();
        debt.lost();
        assert!(!debt.take());
        debt.written();
        debt.flushed();
        debt.lost();
        assert!(!debt.take());
        assert_eq!(debt.word(), 0);
    }

    #[test]
    fn writes_of_a_disk_with_no_volatile_cache_owe_nothing() {
        let mut debt = Debt::new(false, UNFLUSHED);
        assert!(!debt.take());
        debt.written();
        assert_eq!(debt.word(), 0);
        debt.lost();
        assert!(!debt.take());
        assert!(!carried(debt.word(), true));
        assert!(!carried(debt.word(), false));
    }

    #[test]
    fn a_carried_debt_stands_whatever_the_controller_says_of_its_cache() {
        let mut debt = Debt::new(false, OWED);
        assert!(debt.take(), "the carried debt is dropped");
    }

    #[test]
    fn a_reset_that_finds_a_cache_turned_on_owes_for_the_writes_after_it() {
        let mut debt = Debt::new(false, 0);
        debt.cache(true);
        debt.written();
        debt.lost();
        assert!(
            debt.take(),
            "the cache the controller reports now is not seen"
        );
    }

    #[test]
    fn the_word_owes_until_the_client_has_heard() {
        let mut debt = cached();
        debt.written();
        debt.lost();
        assert!(!debt.heard(), "nothing was told yet");
        assert!(debt.take());
        assert_eq!(
            debt.word(),
            OWED,
            "a crash before the client hears drops the debt"
        );
        assert!(debt.heard());
        assert_eq!(debt.word(), 0);
        debt.written();
        debt.sent();
        debt.lost();
        debt.told();
        assert_eq!(
            debt.word(),
            OWED,
            "a crash before the client hears drops the debt"
        );
        assert!(debt.heard());
        assert_eq!(debt.word(), 0);
    }

    #[test]
    fn a_flush_the_reset_interrupted_and_told_settles_it() {
        let mut debt = cached();
        debt.written();
        debt.sent();
        debt.lost();
        debt.told();
        assert!(!debt.take(), "the client was told already");
    }

    #[test]
    fn a_flush_the_reset_interrupted_and_not_told_stays_owed() {
        let mut debt = cached();
        debt.written();
        debt.sent();
        debt.lost();
        assert_eq!(debt.word(), OWED);
        assert!(debt.take());
    }

    #[test]
    fn a_flush_that_failed_by_itself_settles_no_later_loss() {
        let mut debt = cached();
        debt.written();
        debt.sent();
        debt.told();
        debt.lost();
        assert!(debt.take());
    }

    #[test]
    fn an_old_answer_settles_no_second_loss() {
        let mut debt = cached();
        debt.written();
        debt.sent();
        debt.lost();
        debt.written();
        debt.lost();
        debt.told();
        assert!(
            debt.take(),
            "the second loss is not covered by the first answer"
        );
    }

    #[test]
    fn the_word_carries_the_error_to_the_next_instance() {
        // A crash after a confirmed shutdown: the cache was committed.
        let mut debt = cached();
        debt.written();
        assert!(!carried(debt.word(), false));
        // With the shutdown left out it was not.
        assert!(carried(debt.word(), true));
        let mut next = Debt::new(true, OWED);
        assert_eq!(next.word(), OWED, "an end before the FLUSH keeps the debt");
        assert!(carried(next.word(), false));
        assert!(next.take());
        assert!(next.heard());
        assert!(!carried(next.word(), false));
    }
}
