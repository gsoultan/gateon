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
mod inspector;
mod issuer;
mod login;
mod porter;
mod rate;
mod rule;
mod runner;
mod seal;
mod turn;
mod wall;

use std::net::IpAddr;
use std::sync::Arc;

use aws_lc_rs::{digest, hmac};
use beerus::Result;
use gateon_proto::v1;

pub use self::breaker::{Breaker, Ticket};
pub use self::cache::{Cache, CachedAnswer};
pub use self::caller::{Caller, reveal};
pub use self::in_flight::{Busy, InFlight};
pub use self::inspector::{Inspector, Judgment};
pub use self::login::Login;
pub use self::porter::{Porter, is_pretending};
pub use self::rate::Rate;
pub use self::rule::{Match, Rule};
pub use self::runner::Runner;
pub use self::seal::{QUESTION, Seal, Stamp, is_worked};
pub use self::turn::Turn;
pub use self::wall::{Engine, Ground, Head, Read, Settings, Wall, check, is_repeated, unused};
use super::asked::Asked;
use super::files::Files;
pub use crate::data::places::Atlas;
use crate::domain::policy::{Policy, Url, Work};

/// Who requests are counted for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Who(u128);

impl std::fmt::Display for Who {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:032x}", self.0)
    }
}

impl Who {
    /// An address. Who has one IPv6 address has all of its /64.
    pub fn address(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(ip) => Self(ip.to_ipv6_mapped().to_bits()),
            IpAddr::V6(ip) => Self(ip.to_bits() >> 64 << 64 | 1),
        }
    }

    /// The address, if it was made of one: of an IPv6 one, its network's first.
    pub fn ip(self) -> IpAddr {
        let ip = std::net::Ipv6Addr::from_bits(self.0);
        ip.to_ipv4_mapped().map_or_else(|| std::net::Ipv6Addr::from_bits(self.0 >> 64 << 64).into(), IpAddr::V4)
    }

    /// Somebody who has shown who they are. Nobody can choose a name that is
    /// counted as another's.
    pub fn known_by(name: &str) -> Self {
        let hash = digest::digest(&digest::SHA256, name.as_bytes());
        Self(hash.as_ref().first_chunk().map_or(0, |half| u128::from_be_bytes(*half)))
    }

    /// Which of `n` parts of a table it is in.
    pub(super) fn part(self, n: usize) -> usize {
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
    InFlight(Box<InFlight>),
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
    /// Who keeps programs out.
    Porter(Box<Porter>),
    /// What those get who have worked for it.
    Seal(Seal),
    /// Who says whether somebody is a person, and the secret it is asked
    /// with.
    People(Box<(Asked, String)>),
    /// Who looks through its files.
    Inspector(Box<Inspector>),
    /// What its bodies have to be.
    Schema(Rule),
    /// What runs the operator's module.
    Runner(Runner),
    /// What keeps attacks out.
    Wall(Box<Wall>),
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
    /// What the gateway's settings say of programs.
    pub bots: Option<&'a v1::BotManagementConfig>,
    /// A secret of this process, for where the operator has none.
    pub own: &'a [u8],
    /// Who tells people from programs.
    pub turnstile: &'a str,
    /// Where the gateway's own scanner of files is.
    pub scanner: &'a str,
    /// What its firewalls are made from.
    pub ground: &'a Ground<'a>,
}

/// A middleware of a route.
#[derive(Debug)]
pub struct Link {
    /// What it does.
    pub policy: Policy,
    /// What it remembers.
    pub memory: Memory,
    /// What it was read from.
    pub(super) from: Arc<v1::Middleware>,
}

impl Memory {
    /// What those remember that keep attackers and programs out.
    fn of_watch(work: &Work, from: &v1::Middleware, around: &Around<'_>) -> Result<Self> {
        Ok(match work {
            Work::Bots(bots) => Self::Porter(Box::new(Porter::new(bots, around.bots, around.own)?)),
            Work::Pow(work) => {
                let secret = work.secret.as_ref().map(reveal).transpose()?;
                let secret = secret.as_ref().map_or(around.own, |secret| secret.as_bytes());
                Self::Seal(Seal::new(secret, &["work", around.route, &work.difficulty.to_string()], "gateon_pow"))
            }
            Work::Turnstile(turnstile) => {
                let asked = Asked::new(&Url::parse(around.turnstile)?, false, around.files)?;
                Self::People(Box::new((asked, reveal(&turnstile.secret)?)))
            }
            Work::Uploads(how) => Self::Inspector(Box::new(Inspector::new(how, around.files, around.scanner)?)),
            Work::Schema(schema) => Self::Schema(Rule::new(schema)?),
            Work::Module(blob) => Self::Runner(Runner::new(blob)?),
            Work::Firewall(own) => {
                let how = Settings::of(own, |name| from.config.get(name).map(String::as_str), around.ground)?;
                let book = around.ground.shelf.book(around.route, Some(own), around.ground.waf);
                let env = around.ground.env;
                let lesson = around.ground.lessons.lesson(around.route, Some(own), (env.is_learning, env.sample.0));
                let advice =
                    own.advice.0.unwrap_or(env.advisor.usual.0).then(|| own.advice.1.or(env.advisor.usual.1).unwrap_or(0));
                Self::Wall(Box::new(Wall::new(how, around.route.is_empty(), (book, lesson, advice), around.ground)?))
            }
            Work::Recognition(of) => {
                let book = around.ground.shelf.book(around.route, None, around.ground.waf);
                Self::Wall(Box::new(Wall::new(
                    Settings::watching(*of, around.ground),
                    false,
                    (book, <_>::default(), None),
                    around.ground,
                )?))
            }
            _ => Self::None,
        })
    }
}

impl Link {
    /// Reads a middleware. The link there was before is kept when it was read
    /// from the same.
    ///
    /// # Errors
    /// As [`Policy::read`].
    pub fn read(from: &Arc<v1::Middleware>, before: Option<&Arc<Self>>, around: &mut Around<'_>) -> Result<Arc<Self>> {
        // A database can be another one in the same place, and the gateway's
        // own settings can have changed.
        let is_fixed = |before: &&Arc<Self>| {
            !matches!(before.memory, Memory::Atlas(_) | Memory::Porter(_) | Memory::Inspector(_) | Memory::Wall(_))
        };
        let is_kept = |before: &&Arc<Self>| Arc::ptr_eq(&before.from, from) && is_fixed(before);
        if let Some(before) = before.filter(is_kept) {
            return Ok(before.clone());
        }
        let policy = Policy::read(from)?;
        // One route and one middleware, and no two that only look like it.
        let name = format!("{}:{}/{}:", around.route.len(), around.route, from.id);
        let memory = match &policy.work {
            Work::Rate(rate) => Memory::Rate(Box::new(Rate::new(rate, &name))),
            Work::InFlight(most) => Memory::InFlight(Box::new(InFlight::new(most))),
            Work::Breaker(breaker) => Memory::Breaker(Breaker::new(breaker.clone())),
            Work::Cache(cache) => Memory::Cache(Cache::new(cache, &name)),
            Work::Auth(auth) => Caller::new(auth, around)?.map_or(Memory::None, Memory::Caller),
            Work::Signature(how) => Memory::Key(hmac::Key::new(hmac::HMAC_SHA256, reveal(&how.secret)?.as_bytes())),
            Work::Binding(how) => Memory::Key(hmac::Key::new(hmac::HMAC_SHA256, reveal(&how.secret)?.as_bytes())),
            Work::Countries(countries) => Memory::Atlas((around.atlas)(countries.database.as_deref())),
            Work::Forward(forward) => Memory::Asked(Box::new(Asked::new(&forward.at, forward.is_unverified, around.files)?)),
            Work::Login(login) => {
                Login::new(login, around.route, around.management)?.map_or(Memory::None, |login| Memory::Login(Box::new(login)))
            }
            Work::Rules(_) => Memory::Steps(around.steps),
            work => Memory::of_watch(work, from, around)?,
        };
        Ok(Arc::new(Self { policy, memory, from: from.clone() }))
    }
}
