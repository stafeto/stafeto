// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The pin holders of an instance (`Record::pin_holders`, kernel decision of
//! 2027-01-02): MSI devices with no events, through which the service pins
//! the memory of its clients for a device that no ITS names. Init keeps its
//! own handle to each. Once the instance's device stopped, every holder
//! gives back its pins; a device that did not stop keeps every holder for
//! good, so that no pinned frame goes while it may be written.

/// The pin holders of a record at most.
pub const PIN_HOLDERS_MAX: usize = 4;

/// The names in the start data of the copies with MANAGE and TRANSFER, in
/// the order of the holders.
pub const PIN_HOLDER_NAMES: [&str; PIN_HOLDERS_MAX] = ["pins0", "pins1", "pins2", "pins3"];

/// Init's handles to the pin holders of one instance.
pub struct Holders<T> {
    held: [Option<T>; PIN_HOLDERS_MAX],
}

/// How many holders a walk visits: all, or one in the planted break.
const VISITED: usize = if cfg!(feature = "break-init-one-holder") {
    1
} else {
    PIN_HOLDERS_MAX
};

impl<T> Holders<T> {
    pub const fn new() -> Self {
        Holders {
            held: [const { None }; PIN_HOLDERS_MAX],
        }
    }

    /// Keeps `holder` as number `at`, below `PIN_HOLDERS_MAX`, which the
    /// table's checks hold `Record::pin_holders` to.
    pub fn put(&mut self, at: usize, holder: T) {
        self.held[at] = Some(holder);
    }

    /// Shows `visit` every holder: it gives back the holder's pins.
    pub fn each(&self, visit: impl FnMut(&T)) {
        self.held.iter().take(VISITED).flatten().for_each(visit);
    }

    /// Takes every holder out to `keep`, which keeps it for good.
    pub fn take_each(&mut self, keep: impl FnMut(T)) {
        self.held
            .iter_mut()
            .take(VISITED)
            .filter_map(Option::take)
            .for_each(keep);
    }
}

impl<T> Default for Holders<T> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_pin_holder_is_unpinned_or_kept() {
        let mut holders = Holders::new();
        for at in 0..PIN_HOLDERS_MAX {
            holders.put(at, at);
        }
        let mut unpinned = [false; PIN_HOLDERS_MAX];
        holders.each(|&h| unpinned[h] = true);
        assert_eq!(
            unpinned, [true; PIN_HOLDERS_MAX],
            "a holder was not unpinned"
        );
        let mut kept = [false; PIN_HOLDERS_MAX];
        holders.take_each(|h| kept[h] = true);
        assert_eq!(kept, [true; PIN_HOLDERS_MAX], "a holder was not kept");
        let mut left = 0;
        holders.each(|_| left += 1);
        assert_eq!(left, 0, "a kept holder is still there");
    }
}
