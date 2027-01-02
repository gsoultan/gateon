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
    /// It as the nodes give it to each other: since when it is there, in
    /// milliseconds since 1970, a line for each header, none, and its body.
    pub(crate) fn written(headers: &[(String, String)], body: &[u8], now: u64) -> Vec<u8> {
        let mut text = now.to_string();
        headers.iter().for_each(|(name, value)| text.extend(["\n", name, ": ", value]));
        text.push_str("\n\n");
        [text.as_bytes(), body].concat()
    }

    /// One that was written so; nothing when it was not.
    pub(crate) fn read(all: &[u8], now: u64, at: Instant) -> Option<Self> {
        let end = memchr::memmem::find(all, b"\n\n")?;
        let mut lines = std::str::from_utf8(all.get(..end)?).ok()?.split('\n');
        let age = Duration::from_millis(now.saturating_sub(lines.next()?.parse().ok()?));
        let header = |line: &str| line.split_once(": ").map(|(name, value)| (name.to_owned(), value.to_owned()));
        let headers = lines.map(header).collect::<Option<_>>()?;
        Some(Self { headers, body: all.get(end + 2..)?.to_owned(), since: at.checked_sub(age).unwrap_or(at), until: at })
    }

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
    /// What it is called where all nodes keep the same, if they do.
    pub shared: Option<String>,
}

impl Cache {
    pub(super) fn new(from: &policy::Cache, name: &str) -> Self {
        Self {
            life: from.life,
            largest: from.largest,
            entries: usize::try_from(from.entries).unwrap_or(usize::MAX),
            most: MOST.max(from.largest.saturating_mul(4)),
            table: Mutex::default(),
            shared: from.is_shared.then(|| name.to_owned()),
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
        Cache::new(&policy::Cache { life: Duration::from_secs(60), entries, largest: 1024, is_shared: false }, "")
    }

    #[test]
    fn nodes_give_answers_to_each_other() {
        let at = Instant::now();
        let headers = vec![("A".to_owned(), "b: c".to_owned()), ("D".to_owned(), String::new())];
        for (headers, body) in [(headers, &b"x\n\ny\xff"[..]), (Vec::new(), b"")] {
            let text = CachedAnswer::written(&headers, body, 5_000);
            let read = |now| CachedAnswer::read(&text, now, at).map(|one| (one.headers, one.body, at - one.since));
            assert_eq!(read(7_000), Some((headers.clone(), body.to_vec(), Duration::from_secs(2))));
            // Clocks differ.
            assert_eq!(read(4_000).map(|one| one.2), Some(Duration::ZERO));
        }
        for wrong in [&b""[..], b"5000", b"soon\n\n", b"5000\nA\n\n", b"5000\nA: \xff\n\n"] {
            assert!(CachedAnswer::read(wrong, 0, at).is_none(), "{wrong:?}");
        }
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
