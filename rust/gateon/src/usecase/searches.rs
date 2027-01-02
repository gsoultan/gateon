// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Who tries until something gets through the firewall.
//!
//! Who changes an attack after each refusal stays below every limit, and can
//! try hundreds of variants in an hour. The one to look at is the request
//! that got through after them, in the same place.

use std::hash::{BuildHasher, Hash, RandomState};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use super::control::Control;
use crate::domain::bounded::Bounded;
use crate::domain::network::client;

/// In how many places one client is followed. Who is refused in more looks
/// for a door, and not for a way through one.
const PLACES: usize = 8;
/// How many tries are told apart in a place.
pub const MOST_TRIES: usize = 32;
/// How many there are before the one that gets through is told.
const ENOUGH: usize = 5;
/// How long a place is remembered after the last refusal there.
const KEPT: Duration = Duration::from_secs(60 * 60);
/// Into how many the clients are parted of whom some are looked at.
const PARTS: usize = 4096;

/// A place, as a number: its route, method and path.
type Place = u64;

#[derive(Debug)]
struct Tries {
    place: Place,
    /// What was tried, each as a number.
    all: Vec<u64>,
    last: Instant,
}

/// Who was refused where.
#[derive(Debug)]
pub(super) struct Searches {
    names: RandomState,
    since: Instant,
    /// Until when those of a part are looked at, in seconds. Almost every
    /// request ends here.
    watched: Box<[AtomicU32]>,
    /// By what one client can hold.
    clients: Mutex<Option<Bounded<IpAddr, Vec<Tries>>>>,
}

impl Default for Searches {
    fn default() -> Self {
        Self {
            names: RandomState::new(),
            since: Instant::now(),
            watched: (0..PARTS).map(|_| AtomicU32::new(0)).collect(),
            clients: Mutex::default(),
        }
    }
}

impl Searches {
    fn lock(&self) -> MutexGuard<'_, Option<Bounded<IpAddr, Vec<Tries>>>> {
        self.clients.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn part(&self, one: IpAddr) -> Option<&AtomicU32> {
        usize::try_from(self.names.hash_one(one)).ok().and_then(|n| self.watched.get(n % PARTS))
    }

    fn seconds(&self, now: Instant) -> u32 {
        u32::try_from(now.saturating_duration_since(self.since).as_secs()).unwrap_or(u32::MAX)
    }

    /// The same thing tried again is the same number.
    fn number(&self, of: impl Hash) -> u64 {
        self.names.hash_one(of)
    }

    /// `tried` was refused. At most `most` clients are followed, and from
    /// `enough` tries on they are looked at.
    fn refuse(&self, ip: IpAddr, (place, tried): (Place, u64), (most, enough): (usize, usize), now: Instant) {
        let (one, mut clients) = (client(ip), self.lock());
        let clients = clients.get_or_insert_with(|| Bounded::new(most));
        if clients.get(&one).is_none() {
            clients.insert(one, Vec::new());
        }
        let Some(places) = clients.get(&one) else { return };
        places.retain(|tries| now.saturating_duration_since(tries.last) < KEPT);
        let at = places.iter().position(|tries| tries.place == place).unwrap_or_else(|| {
            if places.len() >= PLACES
                && let Some(oldest) = (0..places.len()).min_by_key(|n| places.get(*n).map(|tries| tries.last))
            {
                places.swap_remove(oldest);
            }
            places.push(Tries { place, all: Vec::new(), last: now });
            places.len() - 1
        });
        let Some(tries) = places.get_mut(at) else { return };
        tries.last = now;
        if tries.all.len() < MOST_TRIES && !tries.all.contains(&tried) {
            tries.all.push(tried);
        }
        if tries.all.len() >= enough
            && let Some(until) = self.part(one)
        {
            until.fetch_max(self.seconds(now + KEPT), Relaxed);
        }
    }

    /// After how many refused tries one got through here, if that is enough.
    /// Then it starts again: who goes on getting through is told once.
    fn pass(&self, ip: IpAddr, place: impl FnOnce(&Self) -> Place, enough: usize, now: Instant) -> Option<usize> {
        let one = client(ip);
        self.part(one).filter(|until| until.load(Relaxed) > self.seconds(now))?;
        let (place, mut clients) = (place(self), self.lock());
        let places = clients.as_mut()?.get(&one)?;
        let is_it =
            |tries: &Tries| tries.place == place && tries.all.len() >= enough && now.saturating_duration_since(tries.last) < KEPT;
        let at = places.iter().position(is_it)?;
        Some(places.swap_remove(at).all.len())
    }
}

/// Where a request went: its route, its method, and its path as an
/// application reads it.
pub type Went<'a> = (&'a str, &'a str, &'a str);

impl Control {
    /// How many clients are followed, none where nobody is, and how many
    /// tries are enough.
    fn follows(&self) -> Option<(usize, usize)> {
        let usual = match self.tier().as_str() {
            "minimal" => 256,
            "enterprise" => 4096,
            _ => 1024,
        };
        let (most, enough) = self.env().waf.searches;
        Some((most.unwrap_or(usual), enough.unwrap_or(ENOUGH))).filter(|(most, _)| *most > 0)
    }

    /// What was tried, as a number: another attack is another one, and the
    /// same once more is not.
    pub fn tried(&self, of: impl Hash) -> u64 {
        self.hindsight.0.number(of)
    }

    /// The firewall refused what somebody `tried`.
    pub fn refused(&self, ip: IpAddr, went: Went<'_>, tried: u64) {
        if let Some(limits) = self.follows() {
            self.hindsight.0.refuse(ip, (self.hindsight.0.number(went), tried), limits, Instant::now());
        }
    }

    /// The firewall let somebody through: after how many tries, if they were
    /// looking for a way.
    pub fn got_through(&self, ip: IpAddr, went: Went<'_>) -> Option<usize> {
        let (_, enough) = self.follows()?;
        self.hindsight.0.pass(ip, |searches| searches.number(went), enough, Instant::now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: (usize, usize) = (100, 3);

    fn ip(n: u8) -> IpAddr {
        [192, 0, 2, n].into()
    }

    #[test]
    fn who_gets_through_after_enough_different_tries_is_told_once() {
        let (searches, now) = (Searches::default(), Instant::now());
        let pass = |ip, place| searches.pass(ip, |_| place, 3, now);
        for tried in [1, 2, 2, 2] {
            searches.refuse(ip(1), (7, tried), LIMITS, now);
        }
        assert_eq!(pass(ip(1), 7), None, "the same again is no other try");
        searches.refuse(ip(1), (7, 3), LIMITS, now);
        assert_eq!((pass(ip(2), 7), pass(ip(1), 8)), (None, None), "another client, and another place");
        assert_eq!((pass(ip(1), 7), pass(ip(1), 7)), (Some(3), None));
    }

    #[test]
    fn a_search_is_forgotten_when_it_is_over() {
        let (searches, now) = (Searches::default(), Instant::now());
        (0..3).for_each(|tried| searches.refuse(ip(1), (7, tried), LIMITS, now));
        assert_eq!(searches.pass(ip(1), |_| 7, 3, now + KEPT), None);
        searches.refuse(ip(1), (7, 9), LIMITS, now + KEPT);
        assert_eq!(searches.pass(ip(1), |_| 7, 3, now + KEPT), None, "it began again");
    }

    #[test]
    fn a_flood_takes_so_much_room_and_no_more() {
        let (searches, now) = (Searches::default(), Instant::now());
        for n in 0..u8::MAX {
            (0..4).for_each(|tried| searches.refuse(ip(n), (7, tried), (16, 3), now));
        }
        (0..100).for_each(|tried| searches.refuse(ip(1), (7, tried), (16, 3), now));
        (0..100).for_each(|place| searches.refuse(ip(1), (place, 1), (16, 3), now + Duration::from_secs(1)));
        let mut clients = searches.lock();
        assert!(clients.as_ref().is_some_and(|clients| clients.len() <= 16));
        let places = clients.as_mut().and_then(|clients| clients.get(&ip(1)).map(|places| places.len()));
        assert_eq!(places, Some(PLACES));
    }

    #[test]
    fn so_many_tries_are_told_apart_and_no_more() {
        let (searches, now) = (Searches::default(), Instant::now());
        (0..100).for_each(|tried| searches.refuse(ip(1), (7, tried), LIMITS, now));
        assert_eq!(searches.pass(ip(1), |_| 7, 3, now), Some(MOST_TRIES));
    }
}
