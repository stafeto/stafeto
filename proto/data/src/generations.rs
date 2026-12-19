// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use core::sync::atomic::{AtomicU64, Ordering};

/// A fresh zeroed page per mount. Only the volume worker writes it.
#[repr(transparent)]
pub struct Page([AtomicU64; 512]);

impl Page {
    pub const fn zeroed() -> Self {
        Self([const { AtomicU64::new(0) }; 512])
    }

    pub fn stamp(&self, node: usize) -> Option<u64> {
        let stamp = self.0.get(node)?.load(Ordering::Acquire);
        (stamp != u64::MAX).then_some(stamp)
    }

    /// The caller stages bytes in private memory. Only a successful check
    /// lets those bytes reach the application.
    pub fn checked(
        &self,
        node: usize,
        stamp: u64,
        live: impl FnOnce() -> bool,
        copy: impl FnOnce(),
    ) -> bool {
        if (!cfg!(feature = "break-cache-before-copy") && self.stamp(node) != Some(stamp))
            || !live()
        {
            return false;
        }
        copy();
        core::sync::atomic::fence(Ordering::Acquire);
        cfg!(feature = "break-cache-after-copy") || self.stamp(node) == Some(stamp)
    }

    /// Retire a word permanently on saturation, so no old value returns.
    pub fn invalidate(&self, node: usize) {
        let word = &self.0[node];
        word.store(
            word.load(Ordering::Relaxed).saturating_add(1),
            Ordering::Release,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_or_dead_sessions_cannot_commit_a_copy() {
        let page = Page::zeroed();
        let stamp = page.stamp(63).unwrap();
        assert!(page.checked(63, stamp, || true, || {}));
        assert!(!page.checked(63, stamp, || false, || panic!("dead session")));
        assert!(
            !page.checked(63, stamp, || true, || page.invalidate(63)),
            "during copy"
        );
        assert!(!page.checked(63, stamp, || true, || panic!("stale before copy")));
        assert_eq!(page.stamp(512), None);
        page.0[0].store(u64::MAX - 1, Ordering::Relaxed);
        page.invalidate(0);
        page.invalidate(0);
        assert_eq!(page.stamp(0), None);
    }
}
