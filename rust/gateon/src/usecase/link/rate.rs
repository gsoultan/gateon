// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How many requests a client may send.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::Who;
use crate::domain::policy;

/// How many parts the table has, so that cores rarely wait for each other.
const PARTS: usize = 16;
/// The most clients each part knows. In all it is about 65,000, which take
/// less than four megabytes.
const MOST: usize = 4096;

/// The clients, each with when it will have all of its allowance back, in
/// nanoseconds: that is all there is to know of a bucket that fills.
#[derive(Debug)]
pub struct Rate {
    start: Instant,
    /// How long one request takes to come back.
    each: u64,
    /// How long all of them take.
    all: u64,
    parts: [Mutex<HashMap<Who, u64>>; PARTS],
    /// What it is called where all nodes count together, if they do.
    pub shared: Option<String>,
}

impl Rate {
    pub(crate) fn new(rate: &policy::Rate, name: &str) -> Self {
        let each = 60_000_000_000 / u64::from(rate.per_minute.max(1));
        let parts = std::array::from_fn(|_| Mutex::default());
        let shared = rate.is_shared.then(|| name.to_owned());
        Self { start: Instant::now(), each, all: each.saturating_mul(u64::from(rate.burst.max(1))), parts, shared }
    }

    /// How long one request takes to come back, and how long all of them, in
    /// microseconds with what is left of one.
    pub(crate) fn micros(&self) -> (String, String) {
        let text = |nanos: u64| format!("{}.{:03}", nanos / 1_000, nanos % 1_000);
        (text(self.each), text(self.all))
    }

    /// Counts a request.
    ///
    /// # Errors
    /// How long until there may be another.
    pub fn take(&self, who: Who) -> Result<(), Duration> {
        self.take_at(who, u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX))
    }

    fn take_at(&self, who: Who, now: u64) -> Result<(), Duration> {
        let Some(part) = self.parts.get(who.part(PARTS)) else { return Ok(()) };
        let mut part = part.lock().unwrap_or_else(PoisonError::into_inner);
        let full = part.get(&who).copied().unwrap_or(0).max(now).saturating_add(self.each);
        if let Some(wait) = (full - now).checked_sub(self.all).filter(|wait| *wait > 0) {
            return Err(Duration::from_nanos(wait));
        }
        if part.len() >= MOST && !part.contains_key(&who) {
            self.make_room(&mut part, now);
        }
        part.insert(who, full);
        Ok(())
    }

    /// Forgets those who have all of their allowance: they are as good as
    /// unknown. If that is not enough, it is those who have used the least of
    /// it, so that nobody gets a new one by sending from many addresses.
    fn make_room(&self, part: &mut HashMap<Who, u64>, now: u64) {
        part.retain(|_, full| *full > now);
        let mut limit = self.each;
        while part.len() > MOST - MOST / 8 {
            part.retain(|_, full| full.saturating_sub(now) > limit);
            limit = limit.saturating_mul(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: u64 = 1_000_000_000;

    fn who(n: u128) -> Who {
        Who(n << 64 | 1)
    }

    #[test]
    fn an_allowance_comes_back_as_time_goes_by() {
        let rate = Rate::new(&policy::Rate { per_minute: 60, burst: 2, of: policy::Counted::Address, is_shared: false }, "");
        let take = |n, at| rate.take_at(who(n), at);
        assert_eq!((take(1, 0), take(1, 0), take(2, 0)), (Ok(()), Ok(()), Ok(())));
        assert_eq!(take(1, SECOND / 4), Err(Duration::from_millis(750)));
        assert_eq!((take(1, SECOND), take(1, SECOND)), (Ok(()), Err(Duration::from_secs(1))));
        // However long it was away, it has no more than all.
        assert_eq!((0..3).filter(|_| take(1, 100 * SECOND).is_ok()).count(), 2);
    }

    #[test]
    fn a_crowd_does_not_make_the_table_forget_who_is_over() {
        let rate = Rate::new(&policy::Rate { per_minute: 60, burst: 9, of: policy::Counted::Address, is_shared: false }, "");
        assert!((0..9).all(|_| rate.take_at(who(0), 0).is_ok()));
        for n in 1..100_000 {
            let _ = rate.take_at(who(n), 0);
        }
        assert!(rate.take_at(who(0), 0).is_err());
        let known: usize = rate.parts.iter().map(|p| p.lock().unwrap_or_else(PoisonError::into_inner).len()).sum();
        assert!(known <= PARTS * MOST && known > PARTS * MOST / 4, "{known}");
    }
}
