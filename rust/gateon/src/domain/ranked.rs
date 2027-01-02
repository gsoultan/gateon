// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How much each of many did, for as many of them as did most.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::Hash;
use std::ops::AddAssign;

/// How much somebody did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sums {
    /// The requests.
    pub requests: u64,
    /// The bytes of their bodies.
    pub taken: u64,
    /// The bytes of the answers.
    pub sent: u64,
    /// How long they took together, in microseconds.
    pub micros: u64,
}

impl AddAssign for Sums {
    fn add_assign(&mut self, more: Self) {
        self.requests = self.requests.saturating_add(more.requests);
        self.taken = self.taken.saturating_add(more.taken);
        self.sent = self.sent.saturating_add(more.sent);
        self.micros = self.micros.saturating_add(more.micros);
    }
}

impl Sums {
    /// What is left without `less`.
    pub fn without(self, less: Self) -> Self {
        Self {
            requests: self.requests.saturating_sub(less.requests),
            taken: self.taken.saturating_sub(less.taken),
            sent: self.sent.saturating_sub(less.sent),
            micros: self.micros.saturating_sub(less.micros),
        }
    }

    /// All bytes.
    pub fn bytes(&self) -> u64 {
        self.taken.saturating_add(self.sent)
    }

    /// How much it is: whoever fetches a few large files does as much as
    /// whoever asks for many small ones.
    pub fn weight(&self) -> u64 {
        self.requests.saturating_add(self.bytes() >> 16)
    }
}

/// The ones that did most. What the others did is in one sum, so that all
/// together is right however many there are.
///
/// There may be twice as many as are kept before the lesser half is let go:
/// each that is added pays for a small part of that.
#[derive(Clone, Debug)]
pub struct Ranked<K> {
    all: HashMap<K, Sums>,
    /// What those did that were let go.
    pub others: Sums,
    most: usize,
}

impl<K: Eq + Hash + Clone> Ranked<K> {
    /// Keeps `most` of them.
    pub fn new(most: usize) -> Self {
        Self { all: HashMap::new(), others: Sums::default(), most }
    }

    /// One did so much more.
    pub fn add<Q: Eq + Hash + ToOwned<Owned = K> + ?Sized>(&mut self, key: &Q, more: Sums)
    where
        K: Borrow<Q>,
    {
        if let Some(known) = self.all.get_mut(key) {
            *known += more;
            return;
        }
        if self.all.len() >= self.most.saturating_mul(2) {
            self.thin();
        }
        self.all.insert(key.to_owned(), more);
    }

    /// Adds all that `more` has.
    pub fn append(&mut self, more: Self) {
        self.others += more.others;
        for (key, sums) in more.all {
            self.add(&key, sums);
        }
    }

    /// Lets go of all but those that did most.
    pub fn thin(&mut self) {
        if self.all.len() <= self.most {
            return;
        }
        let mut weights: Vec<u64> = self.all.values().map(Sums::weight).collect();
        let (above, last, _) = weights.select_nth_unstable_by(self.most, |a, b| b.cmp(a));
        let last = *last;
        // Of those that did as much as the first one too many, some may stay.
        let mut room = self.most.saturating_sub(above.iter().filter(|weight| **weight > last).count());
        let others = &mut self.others;
        self.all.retain(|_, sums| {
            let stays = sums.weight() > last || (sums.weight() == last && room > 0);
            room -= usize::from(stays && sums.weight() == last);
            if !stays {
                *others += *sums;
            }
            stays
        });
    }

    /// Whether nobody did anything.
    pub fn is_empty(&self) -> bool {
        self.all.is_empty() && self.others == Sums::default()
    }

    /// Each that is known, in no order.
    pub fn iter(&self) -> impl Iterator<Item = (&K, &Sums)> {
        self.all.iter()
    }

    /// What all did together.
    pub fn total(&self) -> Sums {
        self.all.values().fold(self.others, |mut all, sums| {
            all += *sums;
            all
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn did(requests: u64) -> Sums {
        Sums { requests, taken: 1, sent: 2, micros: 3 }
    }

    #[test]
    fn a_flood_of_names_hides_nobody_who_did_much_and_is_counted_whole() {
        let mut ranked = Ranked::<String>::new(10);
        for n in 0..10_000_u32 {
            ranked.add(&format!("made up {n}"), did(1));
            if n % 5 == 0 {
                ranked.add("busy", did(1));
            }
            assert!(ranked.iter().count() <= 20);
        }
        assert_eq!(ranked.iter().find(|(name, _)| *name == "busy").map(|(_, sums)| sums.requests), Some(2_000));
        assert_eq!(ranked.total(), Sums { requests: 12_000, taken: 12_000, sent: 24_000, micros: 36_000 });
        ranked.thin();
        assert_eq!((ranked.iter().count(), ranked.total().requests), (10, 12_000));
        let mut both = Ranked::new(10);
        both.append(ranked);
        assert_eq!(both.total().requests, 12_000);
    }

    #[test]
    fn whoever_fetches_much_stays_as_well() {
        let mut ranked = Ranked::<u32>::new(2);
        ranked.add(&0, Sums { requests: 1, sent: 10 << 20, ..Sums::default() });
        (1..50).for_each(|n| ranked.add(&n, did(3)));
        ranked.thin();
        assert!(ranked.iter().any(|(name, _)| *name == 0));
    }
}
