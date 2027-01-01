// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A map that holds at most so many keys, for tables keyed by what a request
//! says.

use std::collections::HashMap;
use std::hash::Hash;

/// Keeps what was used lately and forgets the rest.
///
/// It is two maps. New and touched keys live in the young one; when that
/// fills, it becomes the old one and the old one is dropped. Every operation
/// takes constant time however full it is, which a flood of new keys would
/// otherwise make the gateway pay for.
#[derive(Debug)]
pub struct Bounded<K, V> {
    young: HashMap<K, V>,
    old: HashMap<K, V>,
    half: usize,
}

impl<K: Eq + Hash, V> Bounded<K, V> {
    /// Holds at most `capacity` keys, and at least the last half as many.
    pub fn new(capacity: usize) -> Self {
        Self { young: HashMap::new(), old: HashMap::new(), half: (capacity / 2).max(1) }
    }

    /// The value of `key`, which counts as a use.
    pub fn get(&mut self, key: &K) -> Option<&mut V>
    where
        K: Clone,
    {
        if !self.young.contains_key(key) {
            let value = self.old.remove(key)?;
            self.insert(key.clone(), value);
        }
        self.young.get_mut(key)
    }

    /// Sets the value of `key`.
    pub fn insert(&mut self, key: K, value: V) {
        if self.young.len() >= self.half && !self.young.contains_key(&key) {
            self.old = std::mem::take(&mut self.young);
        }
        self.old.remove(&key);
        self.young.insert(key, value);
    }

    /// Forgets `key`.
    pub fn remove(&mut self, key: &K) {
        self.young.remove(key);
        self.old.remove(key);
    }

    /// How many keys it holds.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.young.len() + self.old.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flood_of_keys_leaves_what_is_in_use() {
        let mut map = Bounded::new(100);
        map.insert(0_u32, "kept");
        for key in 1..10_000 {
            map.insert(key, "flood");
            assert!(map.len() <= 100);
            if key % 40 == 0 {
                assert_eq!(map.get(&0).copied(), Some("kept"), "after {key} keys");
            }
        }
        assert!(map.get(&5).is_none());
        map.remove(&0);
        assert!(map.get(&0).is_none());
    }
}
