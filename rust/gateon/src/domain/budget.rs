// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How many requests that check a password or a code one client may send.

use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::bounded::Bounded;
use super::network;

const CLIENTS: usize = 16_384;

/// A token bucket for each client.
#[derive(Debug)]
pub struct Budget {
    buckets: Mutex<Bounded<IpAddr, Bucket>>,
    burst: f64,
}

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Budget {
    /// Lets each client send `per_minute`, all at once if it likes.
    pub fn new(per_minute: u32) -> Self {
        Self { buckets: Mutex::new(Bounded::new(CLIENTS)), burst: f64::from(per_minute.max(1)) }
    }

    /// Spends one request, or says how long until there is one to spend.
    ///
    /// # Errors
    /// The wait, when the budget is spent.
    pub fn take(&self, ip: IpAddr, now: Instant) -> Result<(), Duration> {
        let key = network::client(ip);
        let per_second = self.burst / 60.0;
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        let (tokens, last) = buckets.get(&key).map_or((self.burst, now), |b| (b.tokens, b.last));
        let tokens = (tokens + now.saturating_duration_since(last).as_secs_f64() * per_second).min(self.burst);
        let spent = tokens >= 1.0;
        buckets.insert(key, Bucket { tokens: if spent { tokens - 1.0 } else { tokens }, last: now });
        if spent { Ok(()) } else { Err(Duration::from_secs_f64(((1.0 - tokens) / per_second).ceil())) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_client_spends_its_own_budget_and_earns_it_back() {
        let budget = Budget::new(10);
        let start = Instant::now();
        let (one, other) = (IpAddr::from([192, 0, 2, 1]), IpAddr::from([192, 0, 2, 2]));
        let sent = (0..12).filter(|_| budget.take(one, start).is_ok()).count();
        assert_eq!(sent, 10);
        assert_eq!(budget.take(one, start), Err(Duration::from_secs(6)));
        assert!(budget.take(other, start).is_ok());
        assert!(budget.take(one, start + Duration::from_secs(6)).is_ok());
        assert!(budget.take(one, start + Duration::from_secs(6)).is_err());
    }
}
