// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A middleware where a route has it: what it does, and what it remembers of
//! the requests before.
//!
//! What is remembered is shared by all cores, and outlives a change to
//! anything else: a client does not get a new allowance because somebody
//! saved another route.

mod breaker;
mod cache;
mod in_flight;
mod rate;

use std::net::IpAddr;
use std::sync::Arc;

use beerus::Result;
use gateon_proto::v1;

pub use self::breaker::{Breaker, Ticket};
pub use self::cache::{Cache, CachedAnswer};
pub use self::in_flight::{Busy, InFlight};
pub use self::rate::Rate;
use crate::domain::policy::{Policy, Work};

/// Who requests are counted for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Who(u128);

impl Who {
    /// An address. Who has one IPv6 address has all of its /64.
    pub fn address(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(ip) => Self(ip.to_ipv6_mapped().to_bits()),
            IpAddr::V6(ip) => Self(ip.to_bits() >> 64 << 64 | 1),
        }
    }

    /// Which of `n` parts of a table it is in.
    fn part(self, n: usize) -> usize {
        let mixed = (self.0 ^ self.0 >> 64) as u64;
        usize::try_from(mixed.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32).unwrap_or(0) % n
    }
}

/// What is remembered.
#[derive(Debug)]
pub enum Memory {
    /// Nothing.
    None,
    /// How many requests there were.
    Rate(Box<Rate>),
    /// How many there are.
    InFlight(InFlight),
    /// How they went.
    Breaker(Breaker),
    /// What they were answered.
    Cache(Cache),
}

/// A middleware of a route.
#[derive(Debug)]
pub struct Link {
    /// What it does.
    pub policy: Policy,
    /// What it remembers.
    pub memory: Memory,
    /// What it was read from.
    from: Arc<v1::Middleware>,
}

impl Link {
    /// Reads a middleware. The link there was before is kept when it was read
    /// from the same.
    ///
    /// # Errors
    /// As [`Policy::read`].
    pub fn read(from: &Arc<v1::Middleware>, before: Option<&Arc<Self>>) -> Result<Arc<Self>> {
        if let Some(before) = before.filter(|before| Arc::ptr_eq(&before.from, from)) {
            return Ok(before.clone());
        }
        let policy = Policy::read(from)?;
        let memory = match &policy.work {
            Work::Rate(rate) => Memory::Rate(Box::new(Rate::new(rate))),
            Work::InFlight(most) => Memory::InFlight(InFlight::new(most)),
            Work::Breaker(breaker) => Memory::Breaker(Breaker::new(breaker.clone())),
            Work::Cache(cache) => Memory::Cache(Cache::new(cache)),
            _ => Memory::None,
        };
        Ok(Arc::new(Self { policy, memory, from: from.clone() }))
    }
}
