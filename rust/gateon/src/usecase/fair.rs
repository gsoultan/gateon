// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What one client may ask of the gateway, whatever it asks for and whether
//! a route limits it or not.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use super::control::Control;
use super::link::{Busy, InFlight, Rate, Who};
use crate::config::Env;
use crate::domain::budget::Budget;
use crate::domain::policy;

/// What the clients have left.
#[derive(Debug)]
pub struct Fair {
    sign_ins: Budget,
    at_once: Option<InFlight>,
    rate: Option<Rate>,
}

/// Why one has to wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Over {
    /// It has as many requests open as it may.
    AtOnce,
    /// It sent them too fast, and may send another after this.
    TooFast(Duration),
}

impl Fair {
    pub(super) fn new(env: &Env) -> Self {
        let (at_once, rate) = (env.traffic.at_once, env.traffic.rate);
        Self {
            sign_ins: Budget::new(env.sign_ins_per_minute),
            at_once: at_once.map(|most| InFlight::new(&policy::InFlight { most, is_per_client: true })),
            rate: rate.map(|(per_second, burst)| {
                let (per_minute, of) = (per_second.saturating_mul(60), policy::Counted::Address);
                Rate::new(&policy::Rate { per_minute, burst, of, is_shared: false }, "")
            }),
        }
    }
}

impl Control {
    /// Spends one of the requests `ip` may send without a session, or says
    /// how long until there is another.
    ///
    /// # Errors
    /// The wait.
    pub fn spend(&self, ip: IpAddr) -> Result<(), Duration> {
        self.fair.sign_ins.take(ip, Instant::now())
    }

    /// Counts a request of `client`, which is open until what this answers is
    /// dropped.
    ///
    /// # Errors
    /// Why it is not taken.
    pub fn take_request(&self, client: IpAddr) -> Result<Option<Busy<'_>>, Over> {
        let who = Who::address(client);
        self.fair.rate.as_ref().map_or(Ok(()), |rate| rate.take(who)).map_err(Over::TooFast)?;
        self.fair.at_once.as_ref().map(|places| places.enter(who).ok_or(Over::AtOnce)).transpose()
    }
}
