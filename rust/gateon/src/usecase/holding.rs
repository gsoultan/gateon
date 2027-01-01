// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How much memory the bodies take that have to be held to be looked
//! through: all of them together no more than the host can spare.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// What a body may take without being counted, so that large ones do not keep
/// small ones out.
pub const FREE: u64 = 64 * 1024;

/// What is taken.
#[derive(Debug, Default)]
pub struct Holding(AtomicU64);

/// What one request has of it, until this is dropped.
#[derive(Debug)]
pub struct Share<'a> {
    of: &'a Holding,
    bytes: u64,
}

impl Holding {
    /// Nothing yet.
    pub fn share(&self) -> Share<'_> {
        Share { of: self, bytes: 0 }
    }
}

impl Share<'_> {
    /// Takes more, unless all together would have more than `most`.
    pub fn grow(&mut self, bytes: u64, most: u64) -> bool {
        let before = self.of.0.fetch_add(bytes, Relaxed);
        if before.saturating_add(bytes) > most {
            self.of.0.fetch_sub(bytes, Relaxed);
            return false;
        }
        self.bytes += bytes;
        true
    }
}

impl Drop for Share<'_> {
    fn drop(&mut self) {
        self.of.0.fetch_sub(self.bytes, Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nobody_gets_more_than_there_is() {
        let all = Holding::default();
        let (mut one, mut two) = (all.share(), all.share());
        assert!(one.grow(60, 100) && !two.grow(41, 100) && two.grow(40, 100));
        drop(one);
        assert!(two.grow(60, 100) && !two.grow(1, 100));
        drop(two);
        assert_eq!(all.0.load(Relaxed), 0);
    }
}
