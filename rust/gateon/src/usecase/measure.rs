// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How much is going on.
//!
//! What only the data plane can count is 0 until it counts it.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use gateon_proto::v1;

use super::control::Control;
use crate::data::host::Usage;
use crate::domain::balance::Backend;
use crate::domain::certificate;

/// How long what is known of the certificates is good for: they are files,
/// and every dashboard asks every few seconds.
const KNOWN: Duration = Duration::from_secs(60);

/// How one target does for one route.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Aim {
    /// Where it is.
    pub url: String,
    /// Whether it gets requests: until something is known against it.
    pub is_alive: bool,
    /// The requests it has answered, for all routes together.
    pub requests: u64,
    /// Those of them it failed.
    pub errors: u64,
    /// How long it took for one of them, in microseconds.
    pub micros: u64,
    /// The requests it is working on.
    pub open: u32,
}

impl Aim {
    fn of(backend: &Backend) -> Self {
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        let requests = read(&backend.requests);
        Self {
            url: backend.url.clone(),
            is_alive: backend.is_up(),
            requests,
            errors: read(&backend.errors),
            micros: read(&backend.micros).checked_div(requests).unwrap_or(0),
            open: backend.open.load(Ordering::Relaxed),
        }
    }
}

/// When a certificate ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expiry {
    /// Whose it is.
    pub domain: String,
    /// What the settings call it.
    pub name: String,
    /// In seconds since 1970.
    pub at: i64,
}

/// What is known of the certificates of one configuration, and since when.
pub(super) type Known = Option<(Instant, Arc<v1::GlobalConfig>, Arc<Vec<Expiry>>)>;

/// What the dashboard draws.
#[derive(Debug)]
pub struct Measures {
    /// The machine.
    pub usage: Usage,
    /// Seconds since the start.
    pub uptime: f64,
    /// The targets, by route.
    pub aims: BTreeMap<String, Vec<Aim>>,
    /// The certificates.
    pub expiries: Arc<Vec<Expiry>>,
}

impl Control {
    /// The targets of every route that is not turned off.
    pub fn aims(&self) -> BTreeMap<String, Vec<Aim>> {
        let (objects, plan) = (self.as_it_is(), self.plan());
        let of = |route: &v1::Route| {
            let pool = plan.pool(&route.service_id).filter(|_| !route.disabled)?;
            Some(pool.backends.iter().map(|backend| Aim::of(backend)).collect())
        };
        objects.routes.iter().map(|(id, route)| (id.clone(), of(route).unwrap_or_default())).collect()
    }

    fn expiries(&self) -> Arc<Vec<Expiry>> {
        let config = self.config();
        let mut known = self.known.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, _, found)) = known.as_ref().filter(|(at, of, _)| at.elapsed() < KNOWN && Arc::ptr_eq(of, &config)) {
            return found.clone();
        }
        let certificates = config.tls.iter().flat_map(|tls| &tls.certificates);
        let found = certificates.filter_map(|one| {
            let (domain, at) = certificate::expiry(&self.certificate_file(one).ok()?)?;
            Some(Expiry { domain, name: one.name.clone(), at })
        });
        let found = Arc::new(found.collect::<Vec<_>>());
        *known = Some((Instant::now(), config, found.clone()));
        found
    }

    /// All of it, as it is now.
    pub fn measures(&self) -> Measures {
        Measures { usage: self.usage(), uptime: self.uptime(), aims: self.aims(), expiries: self.expiries() }
    }
}
