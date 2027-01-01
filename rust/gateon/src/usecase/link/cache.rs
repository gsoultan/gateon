// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Answers that are given again.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::domain::policy;

/// The most memory one cache takes, unless one answer may be larger than a
/// quarter of it.
const MOST: u64 = 64 * 1024 * 1024;

/// An answer as the backend gave it.
#[derive(Debug)]
pub struct CachedAnswer {
    /// Its headers.
    pub headers: Vec<(String, String)>,
    /// Its body.
    pub body: Vec<u8>,
    /// Since when it is there.
    pub since: Instant,
    /// Until when it is given.
    until: Instant,
}

impl CachedAnswer {
    fn size(&self) -> u64 {
        let headers: usize = self.headers.iter().map(|(name, value)| name.len() + value.len() + 48).sum();
        (self.body.len() + headers + 256) as u64
    }
}

#[derive(Debug, Default)]
struct Table {
    all: HashMap<Arc<str>, Arc<CachedAnswer>>,
    /// In the order they came.
    order: VecDeque<Arc<str>>,
    size: u64,
}

impl Table {
    fn remove(&mut self, key: &str) {
        if let Some(old) = self.all.remove(key) {
            self.size -= old.size();
        }
    }
}

/// The answers of a route.
#[derive(Debug)]
pub struct Cache {
    /// How long one is given at most.
    pub life: Duration,
    /// The largest body that is kept.
    pub largest: u64,
    entries: usize,
    most: u64,
    table: Mutex<Table>,
}

impl Cache {
    pub(super) fn new(from: &policy::Cache) -> Self {
        Self {
            life: from.life,
            largest: from.largest,
            entries: usize::try_from(from.entries).unwrap_or(usize::MAX),
            most: MOST.max(from.largest.saturating_mul(4)),
            table: Mutex::default(),
        }
    }

    /// The answer that is kept for a request.
    pub fn get(&self, key: &str) -> Option<Arc<CachedAnswer>> {
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        let found = table.all.get(key)?.clone();
        if found.until > Instant::now() {
            return Some(found);
        }
        table.remove(key);
        None
    }

    /// Keeps an answer for so long.
    pub fn put(&self, key: &str, headers: Vec<(String, String)>, body: Vec<u8>, life: Duration) {
        let since = Instant::now();
        let stored = CachedAnswer { headers, body, since, until: since + life };
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        table.remove(key);
        table.size += stored.size();
        let key: Arc<str> = key.into();
        table.all.insert(key.clone(), Arc::new(stored));
        // One that is here again is there twice, and goes with the first.
        table.order.push_back(key);
        while table.size > self.most || table.all.len() > self.entries || table.order.len() > self.entries.saturating_mul(2) {
            let Some(oldest) = table.order.pop_front() else { break };
            table.remove(&oldest);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cache(entries: u32) -> Cache {
        Cache::new(&policy::Cache { life: Duration::from_secs(60), entries, largest: 1024, is_shared: false })
    }

    #[test]
    fn it_holds_so_many_and_forgets_the_oldest() {
        let (cache, long) = (cache(2), Duration::from_secs(60));
        for key in ["a", "b", "b", "b", "c"] {
            cache.put(key, vec![("X".into(), key.into())], key.into(), long);
        }
        assert!(cache.get("a").is_none());
        assert!(cache.get("c").is_some_and(|c| c.body == b"c"));
        cache.put("c", Vec::new(), Vec::new(), Duration::ZERO);
        assert!(cache.get("c").is_none(), "its time is over");
        (0..1000).for_each(|n| cache.put(&n.to_string(), Vec::new(), vec![0; 100], long));
        let table = cache.table.lock().unwrap_or_else(PoisonError::into_inner);
        let size: u64 = table.all.values().map(|s| s.size()).sum();
        assert!(table.all.len() <= 2 && table.order.len() <= 4 && table.size == size, "{table:?}");
    }
}
