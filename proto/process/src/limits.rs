// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Finite process-owned snapshots. Public setters and enforcement follow separately.

use proto_wire::{Reader, Status, Writer};

pub const SUPPLEMENTARY_MAX: usize = 32;
pub const LIMITS: usize = 6;
pub const CORE: usize = 0;
pub const DATA: usize = 1;
pub const FSIZE: usize = 2;
pub const NOFILE: usize = 3;
pub const STACK: usize = 4;
pub const AS: usize = 5;
/// RLIMIT_MEMLOCK: kept in the record apart from `ResourceLimits`, which the
/// services that ask `Who` read; Get and SetLimit take this number.
pub const MEMLOCK: usize = 6;

/// The soft and hard `RLIMIT_FSIZE` a program starts with: none.
const FSIZE_DEFAULT: u64 = if cfg!(feature = "break-fsize-finite") {
    8 * 1024 * 1024
} else {
    u64::MAX
};

/// The bytes of a core under an unlimited `RLIMIT_CORE` (`ulimit -c unlimited`). A core is
/// written by the process that dies, to a disk of the system or to RAM, so it has a bound of
/// its own; a number in `RLIMIT_CORE` raises it.
pub const CORE_UNLIMITED_BYTES: u64 = 8 * 1024 * 1024;

/// The bytes a core may take under the soft limits `core` (`RLIMIT_CORE`) and `fsize`
/// (`RLIMIT_FSIZE`); 0 for no core.
pub fn core_bytes(core: u64, fsize: u64) -> u64 {
    let core = if core == u64::MAX && !cfg!(feature = "break-core-unbounded") {
        CORE_UNLIMITED_BYTES
    } else {
        core
    };
    core.min(fsize)
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Groups {
    pub count: u32,
    pub ids: [u32; SUPPLEMENTARY_MAX],
}
/// Two lists are equal when their counts and the places in use are: a valid list has zeros after
/// them, so this is the comparison of the whole array at the cost of the used part.
impl PartialEq for Groups {
    fn eq(&self, other: &Self) -> bool {
        let used = (self.count as usize).min(SUPPLEMENTARY_MAX);
        self.count == other.count && self.ids[..used] == other.ids[..used]
    }
}
impl Eq for Groups {}
impl Groups {
    pub const EMPTY: Self = Self {
        count: 0,
        ids: [0; SUPPLEMENTARY_MAX],
    };
    /// Copy a complete supplementary list, or report the required count for
    /// an empty destination. Insufficient nonempty storage is left untouched.
    pub fn copy_into(&self, output: &mut [u32]) -> Option<usize> {
        let count = self.count as usize;
        if output.is_empty() {
            return Some(count);
        }
        let destination = output.get_mut(..count)?;
        destination.copy_from_slice(self.ids.get(..count)?);
        Some(count)
    }
    pub fn contains(&self, gid: u32) -> bool {
        self.ids[..self.count as usize].contains(&gid)
    }
    pub fn valid(&self) -> bool {
        let count = self.count as usize;
        count <= SUPPLEMENTARY_MAX
            && !self.ids[..count].contains(&u32::MAX)
            && self.ids[count..].iter().all(|&id| id == 0)
    }
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        if !self.valid() {
            return Err(Status::BadSize);
        }
        #[cfg(target_endian = "little")]
        {
            const {
                assert!(core::mem::size_of::<Groups>() == 4 + 4 * SUPPLEMENTARY_MAX);
            }
            // SAFETY: repr(C) has 1 + SUPPLEMENTARY_MAX initialized u32 words and no padding, in wire byte order.
            w.bytes(unsafe {
                core::slice::from_raw_parts(
                    core::ptr::from_ref(self).cast::<u8>(),
                    4 + 4 * SUPPLEMENTARY_MAX,
                )
            })
        }
        #[cfg(target_endian = "big")]
        {
            w.u32(self.count)?;
            for id in self.ids {
                w.u32(id)?;
            }
            Ok(())
        }
    }
    pub fn read(r: &mut Reader<'_>) -> Result<Self, Status> {
        let count = r.u32()?;
        let raw = r.bytes(4 * SUPPLEMENTARY_MAX)?;
        let mut ids = [0; SUPPLEMENTARY_MAX];
        let (words, _) = raw.as_chunks::<4>();
        for (id, word) in ids.iter_mut().zip(words) {
            *id = u32::from_le_bytes(*word);
        }
        let groups = Self { count, ids };
        if !groups.valid() {
            return Err(Status::BadSize);
        }
        Ok(groups)
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limit {
    pub soft: u64,
    pub hard: u64,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourceLimits {
    pub values: [Limit; LIMITS],
}
impl ResourceLimits {
    pub const fn initial(quota: u64) -> Self {
        let mut values = [Limit {
            soft: quota,
            hard: quota,
        }; LIMITS];
        values[CORE] = Limit { soft: 0, hard: 0 };
        // No limit on the size of a file, as on Linux: the room of each file system is the
        // bound.
        values[FSIZE] = Limit {
            soft: FSIZE_DEFAULT,
            hard: FSIZE_DEFAULT,
        };
        // The layer's table of descriptors names 1 024 numbers: the limit
        // cannot go higher (`posix_fd::Table::set_allocation_limit`).
        values[NOFILE] = Limit {
            soft: 1024,
            hard: 1024,
        };
        // The main stack of a program the loader starts: 1 MiB unless the file asks for a size,
        // 8 MiB at most (`proto_loader::STACK_SIZE` and `STACK_MAX`).
        values[STACK] = Limit {
            soft: 1024 * 1024,
            hard: 8 * 1024 * 1024,
        };
        Self { values }
    }
    /// The limits of data and of the address space that still show the
    /// quota `from` of the record (the value `initial` gave) show `to`; a
    /// lower limit the program set stays. For a child that holds a place of
    /// a grant of quota (spec 2, 3.12.2, K5).
    pub fn raise_memory(&mut self, from: u64, to: u64) {
        for resource in [DATA, AS] {
            let l = &mut self.values[resource];
            if l.hard == from {
                l.hard = to;
            }
            if l.soft == from {
                l.soft = to;
            }
        }
    }
    /// Public limits may be infinite; paid memory limits must remain finite.
    pub fn valid(&self) -> bool {
        self.values.iter().enumerate().all(|(i, l)| {
            l.soft <= l.hard && (l.hard != u64::MAX || matches!(i, CORE | FSIZE | NOFILE))
        })
    }
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        if !self.valid() {
            return Err(Status::BadSize);
        }
        #[cfg(target_endian = "little")]
        {
            const {
                assert!(core::mem::size_of::<ResourceLimits>() == 96);
            }
            // SAFETY: repr(C) consists of 12 initialized u64 fields and no padding, in wire byte order.
            w.bytes(unsafe {
                core::slice::from_raw_parts(core::ptr::from_ref(self).cast::<u8>(), 96)
            })
        }
        #[cfg(target_endian = "big")]
        {
            for l in self.values {
                w.u64(l.soft)?;
                w.u64(l.hard)?;
            }
            Ok(())
        }
    }
    pub fn read(r: &mut Reader<'_>) -> Result<Self, Status> {
        let mut values = [Limit { soft: 0, hard: 0 }; LIMITS];
        for l in &mut values {
            *l = Limit {
                soft: r.u64()?,
                hard: r.u64()?,
            };
        }
        let limits = Self { values };
        if !limits.valid() {
            return Err(Status::BadSize);
        }
        Ok(limits)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExpenditureRoot {
    pub pid: u32,
    pub generation: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn undersized_group_copy_preserves_the_entire_caller_buffer() {
        let mut groups = Groups::EMPTY;
        groups.count = 2;
        groups.ids[..2].copy_from_slice(&[0, 100]);
        assert!(groups.valid());
        assert_eq!(groups.copy_into(&mut []), Some(2));
        let mut small = [12345];
        assert_eq!(groups.copy_into(&mut small), None);
        assert_eq!(small, [12345]);
        let mut enough = [12345; 3];
        assert_eq!(groups.copy_into(&mut enough), Some(2));
        assert_eq!(enough, [0, 100, 12345]);
    }
    #[test]
    fn supported_infinity_survives_wire_while_memory_limits_stay_finite() {
        let mut limits = ResourceLimits::initial(4096);
        for resource in [CORE, FSIZE, NOFILE] {
            limits.values[resource] = Limit {
                soft: u64::MAX,
                hard: u64::MAX,
            };
        }
        let mut w = Writer::new();
        limits.write(&mut w).unwrap();
        assert_eq!(
            ResourceLimits::read(&mut Reader::new(w.as_bytes())),
            Ok(limits)
        );
        for resource in [DATA, AS, STACK] {
            let mut bad = limits;
            bad.values[resource].hard = u64::MAX;
            assert_eq!(bad.write(&mut Writer::new()), Err(Status::BadSize));
        }
    }
    #[test]
    fn full_groups_and_finite_limits_round_trip_and_reject_malformed_bounds() {
        let groups = Groups {
            count: SUPPLEMENTARY_MAX as u32,
            ids: [42; SUPPLEMENTARY_MAX],
        };
        let mut w = Writer::new();
        groups.write(&mut w).unwrap();
        assert_eq!(Groups::read(&mut Reader::new(w.as_bytes())), Ok(groups));
        assert!(
            !Groups {
                count: SUPPLEMENTARY_MAX as u32 + 1,
                ..groups
            }
            .valid()
        );
        assert!(!Groups { count: 0, ..groups }.valid());
        let limits = ResourceLimits::initial(3 * 1024 * 1024);
        let mut w = Writer::new();
        limits.write(&mut w).unwrap();
        assert_eq!(
            ResourceLimits::read(&mut Reader::new(w.as_bytes())),
            Ok(limits)
        );
        for limit in [
            Limit { soft: 2, hard: 1 },
            Limit {
                soft: 1,
                hard: u64::MAX,
            },
        ] {
            let mut bad = limits;
            bad.values[AS] = limit;
            assert_eq!(bad.write(&mut Writer::new()), Err(Status::BadSize));
        }
        assert_eq!(limits.values[CORE].hard, 0);
        assert_eq!(
            limits.values[STACK],
            Limit {
                soft: 1 << 20,
                hard: 8 << 20
            }
        );
        assert_eq!(limits.values[NOFILE].hard, 1024);
    }

    #[test]
    fn a_program_starts_with_no_limit_on_the_size_of_a_file() {
        let fsize = ResourceLimits::initial(32 << 20).values[FSIZE];
        assert_eq!((fsize.soft, fsize.hard), (u64::MAX, u64::MAX));
    }

    #[test]
    fn an_unlimited_core_takes_the_bound_of_cores() {
        assert_eq!(core_bytes(0, u64::MAX), 0);
        assert_eq!(core_bytes(u64::MAX, u64::MAX), CORE_UNLIMITED_BYTES);
        assert_eq!(core_bytes(64 << 20, u64::MAX), 64 << 20);
        assert_eq!(core_bytes(u64::MAX, 4096), 4096);
    }

    #[test]
    fn a_place_of_a_grant_raises_the_untouched_memory_limits_only() {
        let mut l = ResourceLimits::initial(32 << 20);
        l.values[DATA].soft = 8 << 20;
        l.raise_memory(32 << 20, 256 << 20);
        assert_eq!(l.values[DATA].soft, 8 << 20, "set lower by the program");
        assert_eq!(l.values[DATA].hard, 256 << 20);
        assert_eq!(
            l.values[AS],
            Limit {
                soft: 256 << 20,
                hard: 256 << 20
            }
        );
        assert_eq!(l.values[NOFILE], ResourceLimits::initial(0).values[NOFILE]);
        assert!(l.valid());
    }
}
