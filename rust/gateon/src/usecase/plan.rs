// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the traffic is served by: the objects, read once after each change
//! and not once for each request.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use beerus::{Level, Result};
use gateon_proto::v1::entry_point::Type;
use gateon_proto::v1::{self, GlobalConfig};
use kinetio_http::tls::ClientConfig;

use super::backend_tls;
use super::control::Control;
use super::files::Files;
use super::health::Check;
use super::link::Link;
use super::objects::Objects;
use super::secure::Secured;
use crate::domain::balance::{Backend, Balance};
use crate::domain::fail::invalid;
use crate::domain::policy::Work;
use crate::domain::rule::{Asked, Rule};
use crate::domain::target::{Scheme, Target};
use crate::domain::{routing, service};

/// How long an entrypoint waits for a request or an answer when it does not
/// say.
const USUAL: Duration = Duration::from_secs(15);

/// A setting that says nothing when it is zero.
fn wait(value: i32) -> Option<u64> {
    u64::try_from(value).ok().filter(|value| *value > 0)
}

/// A service, ready to take requests.
#[derive(Debug)]
pub struct Pool {
    /// The service's id.
    pub id: String,
    /// Its backends.
    pub backends: Vec<Arc<Backend>>,
    balance: Balance,
    /// What TLS to them is made with, or why it cannot be; none when none of
    /// them speaks it.
    pub tls: Option<Result<ClientConfig, String>>,
    /// The same for those that speak HTTP/2.
    pub multiplexed: Option<Result<ClientConfig, String>>,
    /// The name their certificates have to be for, when it is not their own.
    pub name: Option<String>,
    /// Which settings connections to them were made with.
    pub settings: u64,
    /// How they are tried.
    pub check: Check,
    /// Whether a backend is told who the client is before anything else.
    pub has_proxy_header: bool,
    /// How long a client of a UDP service is remembered.
    pub remembered: Option<Duration>,
    from: Arc<v1::Service>,
}

impl Pool {
    /// The backend the next request goes to.
    pub fn choose(&self) -> Option<&Arc<Backend>> {
        self.balance.choose(&self.backends)
    }

    fn read(from: &Arc<v1::Service>, before: Option<&Self>, files: &Files<'_>, changes: u64) -> Result<Self> {
        let usual = service::usual(from)?;
        let policy = service::Policy::parse(&from.load_balancer_policy);
        let policy = policy.ok_or_else(|| invalid("there is no such load balancer policy"))?;
        let mut backends = Vec::with_capacity(from.weighted_targets.len());
        for of in &from.weighted_targets {
            let known = before.and_then(|b| b.backends.iter().find(|b| b.url == of.url));
            backends.push(match known {
                Some(known) => known.clone(),
                None => Arc::new(Backend::new(&of.url, Target::parse(&of.url, usual)?)),
            });
        }
        let weights: Vec<u32> = from.weighted_targets.iter().map(|t| u32::try_from(t.weight).unwrap_or(0)).collect();
        let check = Check::of(from, usual);
        let needs =
            |scheme: Scheme| backends.iter().any(|b| b.target.scheme == scheme || check.target(&b.target).scheme == scheme);
        let same = before.filter(|before| Arc::ptr_eq(&before.from, from));
        let settings = from.tls_client_config.as_ref().filter(|tls| tls.enabled);
        let tls = |protocol: &[u8]| backend_tls::client(settings, files, protocol).map_err(|e| e.message.to_string());
        Ok(Self {
            id: from.id.clone(),
            balance: Balance::new(policy, &weights),
            tls: match same {
                Some(same) => same.tls.clone(),
                None => needs(Scheme::Https).then(|| tls(b"http/1.1")),
            },
            multiplexed: match same {
                Some(same) => same.multiplexed.clone(),
                None => needs(Scheme::H2).then(|| tls(b"h2")),
            },
            name: settings.map(|tls| tls.server_name.clone()).filter(|name| !name.is_empty()),
            settings: same.map_or(changes, |same| same.settings),
            backends,
            check,
            has_proxy_header: from.l4_proxy_protocol,
            remembered: wait(from.l4_udp_session_timeout_s).map(Duration::from_secs),
            from: from.clone(),
        })
    }
}

/// A route, ready to take requests.
#[derive(Debug)]
pub struct Way {
    /// Which requests it takes.
    pub rule: Rule,
    /// Whether it is served over TLS only.
    pub is_tls_only: bool,
    /// Where it leads; none when there is no such service.
    pub pool: Option<Arc<Pool>>,
    /// What is done to its requests on the way, in this order.
    pub chain: Vec<Arc<Link>>,
    /// Why it cannot be served as it is written, if it cannot.
    pub broken: Option<String>,
}

/// One entrypoint's routes.
#[derive(Debug)]
pub struct Served {
    ways: Vec<Arc<Way>>,
    /// Where what is no HTTP goes, on an entrypoint for that.
    pub stream: Option<Arc<Way>>,
    /// How long a backend may take to begin its answer.
    pub answering: Duration,
}

impl Served {
    /// The route that takes a request.
    pub fn choose(&self, asked: &Asked<'_>) -> Option<&Arc<Way>> {
        self.ways.iter().find(|way| way.rule.is_match(asked))
    }
}

/// Everything the traffic is served by.
#[derive(Debug, Default)]
pub struct Plan {
    /// How often the objects had changed when they were read.
    pub changes: u64,
    entries: HashMap<String, Served>,
    pools: HashMap<String, Arc<Pool>>,
    /// The middlewares where they are, by route and by their own id.
    links: HashMap<(String, String), Arc<Link>>,
    /// What is presented over TLS.
    pub secured: Secured,
    /// What could not be put in force, and why.
    pub troubles: Vec<String>,
}

impl Plan {
    /// An entrypoint, by its id.
    pub fn entry(&self, id: &str) -> Option<&Served> {
        self.entries.get(id)
    }

    /// A service, by its id.
    pub fn pool(&self, id: &str) -> Option<&Arc<Pool>> {
        self.pools.get(id)
    }

    /// The services.
    pub fn pools(&self) -> impl Iterator<Item = &Arc<Pool>> {
        self.pools.values()
    }

    fn read(changes: u64, objects: &Objects, config: &GlobalConfig, files: &Files<'_>, before: &Self) -> Self {
        let mut plan = Self { changes, ..Self::default() };
        for (id, service) in objects.all::<v1::Service>().iter() {
            match Pool::read(service, before.pools.get(id).map(AsRef::as_ref), files, changes) {
                Ok(pool) => {
                    if let Some(Err(why)) = pool.tls.as_ref().or(pool.multiplexed.as_ref()) {
                        plan.troubles.push(format!("service {id:?} cannot be reached over TLS: {why}"));
                    }
                    plan.pools.insert(id.clone(), Arc::new(pool));
                }
                Err(e) => plan.troubles.push(format!("service {id:?} is not in force: {}", e.message)),
            }
        }
        let (routes, middlewares) = (objects.all::<v1::Route>(), objects.all::<v1::Middleware>());
        let mut ways = Vec::new();
        for route in routing::in_order(routes.values().map(AsRef::as_ref)) {
            match Rule::parse(&route.rule) {
                Ok(rule) => ways.push((route, Arc::new(plan.way(route, rule, &middlewares, before)))),
                Err(e) => plan.troubles.push(format!("route {:?} takes no requests: {}", route.id, e.message)),
            }
        }
        let options = objects.all::<v1::TLSOption>();
        plan.secured = Secured::read(&ways, &options, &config.tls.clone().unwrap_or_default(), files, &mut plan.troubles);
        for (id, entrypoint) in objects.all::<v1::EntryPoint>().iter() {
            let stream = |routes: &[(&v1::Route, Arc<Way>)], id: &str, entrypoint: &v1::EntryPoint| {
                let kind = if entrypoint.r#type == Type::Udp { "udp" } else { "tcp" };
                let nothing = Asked { method: "", host: "", path: "", header: &|_| None };
                let is_here = |route: &v1::Route| routing::protocol(route) == kind && routing::is_on(route, id);
                let mut here = routes.iter().filter(|(route, way)| is_here(route) && way.rule.is_match(&nothing));
                here.next().map(|(_, way)| way.clone())
            };
            let stream = stream(&ways, id, entrypoint);
            let is_here = |route: &v1::Route| {
                let is_http = !matches!(routing::protocol(route).as_str(), "tcp" | "udp");
                is_http && routing::is_on(route, id) && routing::is_carried(route, entrypoint)
            };
            let ways = ways.iter().filter(|(route, _)| is_here(route)).map(|(_, way)| way.clone()).collect();
            let answering = wait(entrypoint.write_timeout_ms).map_or(USUAL, Duration::from_millis);
            plan.entries.insert(id.clone(), Served { ways, stream, answering });
        }
        plan
    }

    fn way(&mut self, route: &v1::Route, rule: Rule, middlewares: &BTreeMap<String, Arc<v1::Middleware>>, before: &Self) -> Way {
        let (is_stream, mut broken) = (matches!(routing::protocol(route).as_str(), "tcp" | "udp"), None);
        let mut chain = Vec::with_capacity(route.middlewares.len());
        for id in &route.middlewares {
            let place = (route.id.clone(), id.clone());
            let read = middlewares.get(id).ok_or_else(|| invalid("there is none of that id"));
            let read = read.and_then(|m| Link::read(m, before.links.get(&place)));
            match read {
                Ok(link) if is_stream && !matches!(link.policy.work, Work::Addresses(_)) => {
                    broken =
                        Some(format!("its middleware {id:?} reads requests, and there are none: only ipfilter can be used here"));
                }
                Ok(link) => {
                    self.links.insert(place, link.clone());
                    chain.push(link);
                }
                // One that guards the route is not left out: the route is.
                Err(e) => broken = Some(format!("its middleware {id:?} cannot be used: {}", e.message)),
            }
        }
        if let Some(why) = &broken {
            self.troubles.push(format!("route {:?} turns everybody away: {why}", route.id));
        }
        Way { rule, is_tls_only: route.tls.is_some(), pool: self.pools.get(&route.service_id).cloned(), chain, broken }
    }
}

/// The plan in force.
#[derive(Debug, Default)]
pub struct Plans {
    now: RwLock<Arc<Plan>>,
    reading: Mutex<()>,
}

impl Control {
    /// Whether `plan` is still what the objects say.
    pub fn is_current(&self, plan: &Plan) -> bool {
        plan.changes == self.changes()
    }

    /// How often anything the plan is made of has changed.
    fn changes(&self) -> u64 {
        self.objects.changes().wrapping_add(self.globals.changes())
    }

    /// What the traffic is served by now. What has been saved is in it: a
    /// change is in force once it has been answered.
    pub fn plan(&self) -> Arc<Plan> {
        let now = || self.plans.now.read().unwrap_or_else(PoisonError::into_inner).clone();
        let plan = now();
        if self.is_current(&plan) {
            return plan;
        }
        let _one_at_a_time = self.plans.reading.lock().unwrap_or_else(PoisonError::into_inner);
        let before = now();
        if self.is_current(&before) {
            return before;
        }
        let changes = self.changes();
        let plan = Arc::new(Plan::read(changes, &self.objects, &self.config(), &Files::of(&self.env), &before));
        for trouble in plan.troubles.iter().filter(|t| !before.troubles.contains(t)) {
            self.log(Level::Warn, "the configuration is not in force as a whole", &[("why", trouble)]);
        }
        *self.plans.now.write().unwrap_or_else(PoisonError::into_inner) = plan.clone();
        plan
    }

    /// The settings that connections to backends are kept by.
    pub fn transport(&self) -> v1::TransportConfig {
        GlobalConfig::clone(&self.config()).transport.unwrap_or_default()
    }
}
