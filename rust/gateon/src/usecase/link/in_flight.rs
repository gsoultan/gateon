// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How many requests may be open at once.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use super::Who;
use crate::domain::policy;

/// The requests that are open, by whose they are. There are never more
/// clients in it than requests.
#[derive(Debug)]
pub struct InFlight {
    most: u32,
    /// Whether the limit is for each client, and not for all of them.
    pub is_per_client: bool,
    open: Mutex<HashMap<Who, u32>>,
}

/// A request that counts as open until this is dropped.
#[derive(Debug)]
pub struct Busy<'a>(&'a InFlight, Who);

impl InFlight {
    pub(super) fn new(from: &policy::InFlight) -> Self {
        Self { most: from.most, is_per_client: from.is_per_client, open: Mutex::default() }
    }

    /// A place for a request, if there is one.
    pub fn enter(&self, who: Who) -> Option<Busy<'_>> {
        let who = if self.is_per_client { who } else { Who(0) };
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let count = open.entry(who).or_default();
        // One that is refused is known already.
        (*count < self.most).then(|| *count += 1).map(|()| Busy(self, who))
    }
}

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        let mut open = self.0.open.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = open.get_mut(&self.1) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_place_is_free_again_when_its_request_is_over() {
        for (is_per_client, others) in [(true, 1), (false, 0)] {
            let places = InFlight::new(&policy::InFlight { most: 2, is_per_client });
            let (one, two) = (places.enter(Who(1)), places.enter(Who(1)));
            assert!(one.is_some() && two.is_some() && places.enter(Who(1)).is_none());
            assert_eq!(places.enter(Who(2)).iter().count(), others);
            drop(one);
            assert!(places.enter(Who(1)).is_some());
            drop(two);
            assert!(places.open.lock().is_ok_and(|open| open.is_empty()));
        }
    }
}
