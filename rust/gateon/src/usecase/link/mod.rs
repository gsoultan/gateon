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
mod caller;
mod in_flight;
mod issuer;
mod login;
mod rate;

use std::net::IpAddr;
use std::sync::Arc;

use aws_lc_rs::{digest, hmac};
use beerus::Result;
use gateon_proto::v1;

pub use self::breaker::{Breaker, Ticket};
pub use self::cache::{Cache, CachedAnswer};
pub use self::caller::{Caller, reveal};
pub use self::in_flight::{Busy, InFlight};
pub use self::login::Login;
pub use self::rate::Rate;
use super::asked::Asked;
use super::files::Files;
pub use crate::data::places::Atlas;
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

    /// Somebody who has shown who they are. Nobody can choose a name that is
    /// counted as another's.
    pub fn known_by(name: &str) -> Self {
        let hash = digest::digest(&digest::SHA256, name.as_bytes());
        Self(hash.as_ref().first_chunk().map_or(0, |half| u128::from_be_bytes(*half)))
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
    /// What its callers are checked with.
    Caller(Caller),
    /// What its requests are signed with.
    Key(hmac::Key),
    /// Where addresses are, when there is a database that says it.
    Atlas(Option<Arc<Atlas>>),
    /// How many steps each of its expressions may take.
    Steps(u64),
    /// Who decides about them.
    Asked(Box<Asked>),
    /// Where its browsers sign in.
    Login(Box<Login>),
}

/// What a middleware is given of the gateway.
pub struct Around<'a> {
    /// The database a middleware names, or the gateway's own.
    pub atlas: &'a mut dyn FnMut(Option<&str>) -> Option<Arc<Atlas>>,
    /// As of [`Memory::Steps`].
    pub steps: u64,
    /// Where files are that settings name.
    pub files: &'a Files<'a>,
    /// The port of the management listener.
    pub management: u16,
    /// The route it is for.
    pub route: &'a str,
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
    pub fn read(from: &Arc<v1::Middleware>, before: Option<&Arc<Self>>, around: &mut Around<'_>) -> Result<Arc<Self>> {
        // A database can be another one in the same place.
        let is_kept = |before: &&Arc<Self>| Arc::ptr_eq(&before.from, from) && !matches!(before.memory, Memory::Atlas(_));
        if let Some(before) = before.filter(is_kept) {
            return Ok(before.clone());
        }
        let policy = Policy::read(from)?;
        let memory = match &policy.work {
            Work::Rate(rate) => Memory::Rate(Box::new(Rate::new(rate))),
            Work::InFlight(most) => Memory::InFlight(InFlight::new(most)),
            Work::Breaker(breaker) => Memory::Breaker(Breaker::new(breaker.clone())),
            Work::Cache(cache) => Memory::Cache(Cache::new(cache)),
            Work::Auth(auth) => Caller::new(auth, around)?.map_or(Memory::None, Memory::Caller),
            Work::Signature(how) => Memory::Key(hmac::Key::new(hmac::HMAC_SHA256, reveal(&how.secret)?.as_bytes())),
            Work::Countries(countries) => Memory::Atlas((around.atlas)(countries.database.as_deref())),
            Work::Forward(forward) => Memory::Asked(Box::new(Asked::new(&forward.at, forward.is_unverified, around.files)?)),
            Work::Login(login) => {
                Login::new(login, around.route, around.management)?.map_or(Memory::None, |login| Memory::Login(Box::new(login)))
            }
            Work::Rules(_) => Memory::Steps(around.steps),
            _ => Memory::None,
        };
        Ok(Arc::new(Self { policy, memory, from: from.clone() }))
    }
}
