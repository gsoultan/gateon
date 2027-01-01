// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How many clients an entrypoint has at once, on all cores together.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::domain::network;

/// The places at one entrypoint.
#[derive(Debug)]
pub struct Places {
    most: usize,
    each: usize,
    taken: Mutex<Taken>,
}

#[derive(Debug, Default)]
struct Taken {
    all: usize,
    by: HashMap<IpAddr, usize>,
}

/// A place somebody has, for as long as this lives.
#[derive(Debug)]
pub struct Place {
    at: Arc<Places>,
    by: IpAddr,
}

impl Places {
    /// So many places, and so many for one client.
    pub fn new(most: usize, each: usize) -> Arc<Self> {
        Arc::new(Self { most, each, taken: Mutex::default() })
    }

    /// Gives a client a place, if there is one. Whoever is on this host may
    /// take as many as there are.
    pub fn take(self: &Arc<Self>, client: IpAddr) -> Option<Place> {
        let by = network::client(client);
        let mut taken = self.taken();
        let has = taken.by.get(&by).copied().unwrap_or(0);
        if taken.all >= self.most || (has >= self.each && !by.is_loopback()) {
            return None;
        }
        taken.all += 1;
        taken.by.insert(by, has + 1);
        drop(taken);
        Some(Place { at: self.clone(), by })
    }

    fn taken(&self) -> MutexGuard<'_, Taken> {
        self.taken.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut taken = self.at.taken();
        taken.all = taken.all.saturating_sub(1);
        match taken.by.get_mut(&self.by) {
            Some(has) if *has > 1 => *has -= 1,
            _ => drop(taken.by.remove(&self.by)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nobody_takes_more_than_their_share() {
        let places = Places::new(3, 2);
        let take = |text: &str| text.parse().ok().and_then(|ip| places.take(ip));
        // The rest of an address is the client's own choice.
        let (first, second) = (take("2001:db8::1"), take("2001:db8::2"));
        assert!(first.is_some() && second.is_some() && take("2001:db8::3").is_none());
        let other = take("192.0.2.1");
        assert!(other.is_some() && take("192.0.2.2").is_none(), "one too many");
        drop(first);
        assert!(take("2001:db8::3").is_some() && take("127.0.0.1").is_some());
        drop((second, other));
        let taken = places.taken();
        assert_eq!((taken.all, taken.by.len()), (0, 0), "nothing is kept of those who left");
    }
}
