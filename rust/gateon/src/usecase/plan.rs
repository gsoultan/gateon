// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the traffic is served by: the objects, read once after each change
//! and not once for each request.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, SystemTime};

use beerus::{Level, Result};
use gateon_proto::v1::entry_point::Type;
use gateon_proto::v1::{self, GlobalConfig};
use gateon_waf::gwaf::Waf;

use super::backend_tls::{self, Identity, Terms};
use super::control::Control;
use super::feeds::is_believed;
use super::files::Files;
use super::health::Check;
use super::link::{Around, Atlas, Engine, Ground, Link, unused};
use super::secure::{Given, Secured};
use super::store::{Server, server};
use crate::config::Management;
use crate::data::{WafException, WafRule};
use crate::domain::balance::{Backend, Balance};
use crate::domain::fail::invalid;
use crate::domain::forward::Streams;
use crate::domain::geofence::Countries;
use crate::domain::hail::Version;
use crate::domain::policy::{self, Work};
use crate::domain::rule::{Asked, Rule};
use crate::domain::tally::Tally;
use crate::domain::target::{Scheme, Target};
use crate::domain::trap::{self, Decoys};
use crate::domain::{self, on_demand, routing, sample, service};

/// How long an entrypoint waits for a request or an answer when it does not
/// say.
const USUAL: Duration = Duration::from_secs(15);

/// When a file was written, how long it is, and which it is.
type Stamp = (Option<SystemTime>, u64, u64);

/// A setting that says nothing when it is zero.
fn wait(value: i32) -> Option<u64> {
    u64::try_from(value).ok().filter(|value| *value > 0)
}

/// How a target is told who the client is. Over HTTP/2 a connection is shared
/// by clients, so there is nobody to name.
fn hail(of: &v1::Target, target: &Target) -> Option<Version> {
    Version::of(of).filter(|_| !matches!(target.scheme, Scheme::H2 | Scheme::H2c))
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
    pub tls: Option<Terms>,
    /// The same for those that speak HTTP/2.
    pub multiplexed: Option<Terms>,
    /// Who else the gateway is to them, for which requests.
    pub identities: Arc<[Identity]>,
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

    /// Who the gateway is to them for a request to `host` with these headers,
    /// if not who it usually is.
    pub fn identity<'a>(&self, host: &str, header: impl Fn(&str) -> Option<&'a str>) -> Option<usize> {
        self.identities.iter().position(|one| one.is_for(host, &header))
    }

    /// What TLS is made with as `identity`, for HTTP/1.1 and for HTTP/2, and
    /// what tells those connections from others.
    pub fn terms(&self, identity: Option<usize>) -> (Option<&Terms>, Option<&Terms>, u64) {
        match identity.and_then(|at| self.identities.get(at).map(|one| (one, at as u64 + 1))) {
            Some((one, number)) => (one.tls.as_ref(), one.multiplexed.as_ref(), self.settings | number << 48),
            None => (self.tls.as_ref(), self.multiplexed.as_ref(), self.settings),
        }
    }

    /// How a backend is told who the client is where no HTTP is spoken.
    pub fn hail(&self, backend: &Backend) -> Option<Version> {
        backend.hail.or(self.has_proxy_header.then_some(Version::One))
    }

    /// Reads one. Unless the files `are_same` as `before`, what it speaks
    /// TLS with is read again.
    pub(super) fn read(
        from: &Arc<v1::Service>,
        (before, are_same): (Option<&Self>, bool),
        files: &Files<'_>,
        changes: u64,
    ) -> Result<Self> {
        let usual = service::usual(from)?;
        let policy = service::Policy::parse(&from.load_balancer_policy);
        let policy = policy.ok_or_else(|| invalid("there is no such load balancer policy"))?;
        let mut backends = Vec::with_capacity(from.weighted_targets.len());
        for of in &from.weighted_targets {
            let known = before.and_then(|b| b.backends.iter().find(|b| b.url == of.url && b.hail == hail(of, &b.target)));
            backends.push(match known {
                Some(known) => known.clone(),
                None => {
                    let target = Target::parse(&of.url, usual)?;
                    let hail = hail(of, &target);
                    Arc::new(Backend::new(&of.url, target, hail))
                }
            });
        }
        let weights: Vec<u32> = from.weighted_targets.iter().map(|t| u32::try_from(t.weight).unwrap_or(0)).collect();
        let check = Check::of(from, usual);
        let needs =
            |scheme: Scheme| backends.iter().any(|b| b.target.scheme == scheme || check.target(&b.target).scheme == scheme);
        // Backends may come and go without the others being connected to anew.
        let same = before.filter(|before| are_same && before.from.tls_client_config == from.tls_client_config);
        let kept = |of: fn(&Self) -> &Option<Terms>| same.and_then(|same| of(same).clone());
        let settings = from.tls_client_config.as_ref().filter(|tls| tls.enabled);
        let tls = |protocol: &[u8]| backend_tls::client(settings, files, protocol).map_err(|e| e.message.to_string());
        let needs = (needs(Scheme::Https), needs(Scheme::H2));
        Ok(Self {
            id: from.id.clone(),
            identities: same
                .filter(|same| (same.tls.is_some(), same.multiplexed.is_some()) == needs)
                .map_or_else(|| Identity::all(settings, files, needs).into(), |same| same.identities.clone()),
            balance: Balance::new(policy, &weights),
            tls: needs.0.then(|| kept(|p| &p.tls).unwrap_or_else(|| tls(b"http/1.1"))),
            multiplexed: needs.1.then(|| kept(|p| &p.multiplexed).unwrap_or_else(|| tls(b"h2"))),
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
    /// The route.
    pub id: String,
    /// Which requests it takes.
    pub rule: Rule,
    /// Whether it is served over TLS only.
    pub is_tls_only: bool,
    /// The set of TLS options it is served with, if not with the usual ones.
    pub option: Option<String>,
    /// Where it leads; none when there is no such service.
    pub pool: Option<Arc<Pool>>,
    /// Which of its answers are streams.
    pub streams: Streams,
    /// What is done to its requests on the way, in this order.
    pub chain: Vec<Arc<Link>>,
    /// Why it cannot be served as it is written, if it cannot.
    pub broken: Option<String>,
    /// What became of its requests, for as long as there is such a route.
    pub tally: Arc<Tally>,
}

/// One entrypoint's routes.
#[derive(Debug)]
pub struct Served {
    /// What people call it.
    pub name: String,
    /// What became of all requests that came to it.
    pub all: Arc<Tally>,
    /// What became of those that no route took.
    pub astray: Arc<Tally>,
    ways: Vec<Arc<Way>>,
    /// Where what is no HTTP goes, on an entrypoint for that.
    pub stream: Option<Arc<Way>>,
    /// How long a backend may take to begin its answer, and how long one that
    /// is no stream may then take.
    pub answering: Duration,
    /// Whether all that comes to it is written in the access log.
    pub is_logged: bool,
}

impl Served {
    /// The route that takes a request.
    pub fn choose(&self, asked: &Asked<'_>) -> Option<&Arc<Way>> {
        self.ways.iter().find(|way| way.rule.is_match(asked))
    }
}

/// What a plan is read from.
struct Source<'a> {
    control: &'a Control,
    config: &'a GlobalConfig,
    files: &'a Files<'a>,
    /// The plan there was.
    before: &'a Plan,
    ground: &'a Ground<'a>,
}

/// What every request passes, or why nothing may be served.
type First = Result<Vec<Arc<Link>>, String>;

/// Everything the traffic is served by.
#[derive(Debug, Default)]
pub struct Plan {
    /// How often the objects had changed when they were read.
    pub changes: u64,
    entries: HashMap<String, Served>,
    pools: HashMap<String, Arc<Pool>>,
    /// The service of each route, and what became of its requests.
    tallies: BTreeMap<String, (String, Arc<Tally>)>,
    /// The middlewares where they are, by route and by their own id.
    links: HashMap<(String, String), Arc<Link>>,
    /// Which countries may reach this gateway at all, by which database.
    pub fence: Option<(Countries, Option<Arc<Atlas>>)>,
    /// Whether who is on a list of malicious addresses is turned away.
    pub turns_listed_away: bool,
    /// Of how many requests that go well one is traced; none where none is.
    pub one_traced_in: Option<u32>,
    /// How much a trace has of each body, if it has any.
    pub sampled: Option<usize>,
    /// What its nodes know together is there.
    pub redis: Option<Arc<Server>>,
    /// The databases that are read, each with what its file was like.
    atlases: HashMap<PathBuf, (Stamp, Arc<Atlas>)>,
    /// What only somebody comes upon who looks for a way in, on any route.
    pub decoys: Decoys,
    /// Whether pages get a link to one that the gateway makes up.
    pub is_luring: bool,
    /// What its firewalls run.
    engines: Vec<(Engine, Arc<Waf>)>,
    /// What the operator wrote for them.
    rules: Arc<[WafRule]>,
    exceptions: Arc<[WafException]>,
    /// The hosts that have their certificate without anybody adding it.
    pub wanted: BTreeSet<String>,
    /// How often a certificate or a key had been written.
    written: u64,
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

    /// The routes, each with the service it leads to and what became of its
    /// requests.
    pub fn tallies(&self) -> impl Iterator<Item = (&str, &str, &Tally)> {
        self.tallies.iter().map(|(route, (service, tally))| (route.as_str(), service.as_str(), &**tally))
    }

    /// The entrypoints.
    pub fn entries(&self) -> impl Iterator<Item = &Served> {
        self.entries.values()
    }

    /// The middlewares where they are, by route and by their own id.
    pub fn links(&self) -> impl Iterator<Item = (&(String, String), &Arc<Link>)> {
        self.links.iter()
    }

    /// The database at `path`. One that has not changed is not read again.
    fn atlas(&mut self, path: PathBuf, before: &Self) -> Option<Arc<Atlas>> {
        let about = std::fs::metadata(&path).ok()?;
        let stamp = (about.modified().ok(), about.len(), about.ino());
        let known = self.atlases.get(&path).or_else(|| before.atlases.get(&path)).filter(|(of, _)| *of == stamp);
        let atlas = known.map(|(_, atlas)| atlas.clone()).or_else(|| Atlas::read(&path).map(Arc::new))?;
        self.atlases.insert(path, (stamp, atlas.clone()));
        Some(atlas)
    }

    fn fence(&mut self, control: &Control, config: &GlobalConfig, before: &Self) {
        self.turns_listed_away = is_believed(config);
        let Some(list) = Countries::of(config.geoip.as_ref()) else { return };
        let atlas = control.geoip(config.geoip.as_ref()).and_then(|(path, _)| self.atlas(path, before));
        if atlas.is_none() {
            self.troubles.push(domain::geofence::fence(config.geoip.as_ref(), false).reason);
        }
        self.fence = Some((list, atlas));
    }

    fn share(&mut self, control: &Control, config: &GlobalConfig) {
        match server(config.redis.as_ref(), &control.env.redis) {
            Ok(server) => self.redis = server.map(Arc::new),
            Err(e) => self.troubles.push(format!("nothing is shared with other nodes: {}", e.message)),
        }
    }

    fn decoy(&mut self, config: &GlobalConfig) {
        let set = config.security_advanced.as_ref().and_then(|all| all.deception.as_ref());
        (self.decoys, self.is_luring) = policy::decoys(set).unwrap_or_else(|e| {
            self.troubles.push(format!("only the usual traps are set: {}", e.message));
            (Decoys { traps: trap::USUAL.map(str::to_owned).into(), ..Decoys::default() }, false)
        });
    }

    /// What the gateway's settings have every request pass before its
    /// route's own middlewares.
    ///
    /// # Errors
    /// When the firewall is on and cannot be had.
    fn first(&mut self, source: &Source<'_>) -> First {
        let (mut all, mut waf) = (Vec::new(), Vec::new());
        if source.ground.waf.is_some() {
            waf.push(v1::Middleware { id: "waf".into(), r#type: "waf".into(), ..v1::Middleware::default() });
        }
        for middleware in policy::everywhere(source.config.security_advanced.as_ref()).into_iter().chain(waf) {
            let place = (String::new(), middleware.id.clone());
            // It is the same as long as it says the same.
            let known = source.before.links.get(&place).map(|link| &link.from).filter(|from| ***from == middleware);
            let from = known.cloned().unwrap_or_else(|| Arc::new(middleware));
            match self.link(&from, &place, source) {
                Ok(link) => {
                    self.links.insert(place, link.clone());
                    all.push(link);
                }
                Err(e) if from.r#type == "waf" => return Err(format!("the firewall is on and cannot be had: {}", e.message)),
                Err(e) => self.troubles.push(format!("the setting {:?} is not in force: {}", place.1, e.message)),
            }
        }
        Ok(all)
    }

    fn reach(&mut self, control: &Control, files: &Files<'_>, before: &Self) {
        let own = Management::of(&control.env, control.config().management.as_ref()).map_or(0, |own| own.addr.port());
        for (id, service) in control.objects.all::<v1::Service>().iter() {
            let service = control.discovered(service, own, &mut self.troubles);
            match Pool::read(
                &service,
                (before.pools.get(id).map(AsRef::as_ref), self.written == before.written),
                files,
                self.changes,
            ) {
                Ok(pool) => {
                    if let Some(Err(why)) = pool.tls.as_ref().or(pool.multiplexed.as_ref()) {
                        self.troubles.push(format!("service {id:?} cannot be reached over TLS: {why}"));
                    }
                    for why in pool.identities.iter().filter_map(Identity::trouble) {
                        self.troubles.push(format!("service {id:?} cannot be shown one of its client certificates: {why}"));
                    }
                    let is_deaf = |(of, b): (&v1::Target, &Arc<Backend>)| of.proxy_protocol_enabled && b.hail.is_none();
                    if service.weighted_targets.iter().zip(&pool.backends).any(is_deaf) {
                        self.troubles.push(format!(
                            "service {id:?} is not told who the client is where it speaks HTTP/2: \
                             one connection carries the requests of many, and the PROXY protocol names one"
                        ));
                    }
                    self.pools.insert(id.clone(), Arc::new(pool));
                }
                Err(e) => self.troubles.push(format!("service {id:?} is not in force: {}", e.message)),
            }
        }
    }

    fn read(changes: u64, control: &Control, before: &Self) -> Self {
        let (objects, config, files) = (&control.objects, &*control.config(), &Files::of(&control.env));
        let mut plan = Self { changes, written: control.written.load(Ordering::Acquire), ..Self::default() };
        (plan.rules, plan.exceptions) = control.rules_now((&before.rules, &before.exceptions));
        plan.watch(control, config);
        plan.fence(control, config, before);
        plan.share(control, config);
        plan.decoy(config);
        plan.reach(control, files, before);
        let (routes, middlewares) = (objects.all::<v1::Route>(), objects.all::<v1::Middleware>());
        let tally = |id: &String| before.tallies.get(id).map(|(_, tally)| tally.clone()).unwrap_or_default();
        plan.tallies = routes.iter().map(|(id, route)| (id.clone(), (route.service_id.clone(), tally(id)))).collect();
        let read: Vec<_> = routing::in_order(routes.values().map(AsRef::as_ref))
            .into_iter()
            .map(|route| (route, Rule::parse(&route.rule)))
            .collect();
        let rules_read = read.iter().filter_map(|(_, rule)| rule.as_ref().ok());
        let hosts: Vec<_> = rules_read.flat_map(Rule::hosts).map(str::to_owned).collect();
        let (tier, rules, mut ways) = (control.tier(), (plan.rules.clone(), plan.exceptions.clone()), Vec::new());
        let ground = Ground {
            waf: config.waf.as_ref().filter(|waf| waf.enabled),
            tier: &tier,
            env: &control.env.waf,
            hosts: &hosts,
            rules: &rules.0,
            exceptions: &rules.1,
            shelf: control.shelf(),
            lessons: &control.lessons,
            first: <_>::default(),
            before: &before.engines,
            engines: <_>::default(),
        };
        let source = Source { control, config, files, before, ground: &ground };
        let first = plan.first(&source);
        for (route, rule) in read {
            match rule {
                Ok(rule) => {
                    let way = plan.way((route, rule), (&first, &middlewares), &source);
                    ways.push((route, Arc::new(way)));
                }
                Err(e) => plan.troubles.push(format!("route {:?} takes no requests: {}", route.id, e.message)),
            }
        }
        let (options, tls) = (objects.all::<v1::TLSOption>(), config.tls.clone().unwrap_or_default());
        plan.wanted = on_demand::wanted(ways.iter().map(|(route, way)| (*route, way.rule.host())), &tls);
        let given = Given { options: &options, settings: &tls, wanted: &plan.wanted, files, before: &before.secured };
        plan.secured = Secured::read(&ways, &given, &mut plan.troubles);
        plan.miss();
        plan.enter(&ways, &objects.all::<v1::EntryPoint>(), before);
        plan.engines = ground.engines.into_inner();
        plan
    }

    /// What is kept of requests, and which settings say nothing.
    fn watch(&mut self, control: &Control, config: &v1::GlobalConfig) {
        self.troubles.extend(config.waf.iter().flat_map(unused));
        self.sampled = config.debugger.as_ref().and_then(|debugger| sample::most(debugger.enabled, debugger.max_body_size));
        // What goes to somebody else is traced even where nothing is kept.
        self.one_traced_in = control.traces_one_in().or_else(|| control.sends_spans().then_some(1));
    }

    /// Says which middlewares lack the Redis they need.
    fn miss(&mut self) {
        if self.redis.is_none() {
            let lone = self.links.iter().filter_map(|((route, id), link)| Some((route, id, link.policy.shares()?)));
            let told = lone.map(|(route, id, setting)| {
                format!("middleware {id:?} of route {route:?} needs a Redis for {setting}, and this gateway has none")
            });
            self.troubles.extend(told.collect::<Vec<_>>());
        }
    }

    fn enter(&mut self, ways: &[(&v1::Route, Arc<Way>)], entrypoints: &BTreeMap<String, Arc<v1::EntryPoint>>, before: &Self) {
        for (id, entrypoint) in entrypoints {
            let stream = |routes: &[(&v1::Route, Arc<Way>)], id: &str, entrypoint: &v1::EntryPoint| {
                let kind = if entrypoint.r#type == Type::Udp { "udp" } else { "tcp" };
                let nothing = Asked { method: "", host: "", path: "", header: &|_| None };
                let is_here = |route: &v1::Route| routing::protocol(route) == kind && routing::is_on(route, id);
                let mut here = routes.iter().filter(|(route, way)| is_here(route) && way.rule.is_match(&nothing));
                here.next().map(|(_, way)| way.clone())
            };
            let stream = stream(ways, id, entrypoint);
            let is_here = |route: &v1::Route| {
                let is_http = !matches!(routing::protocol(route).as_str(), "tcp" | "udp");
                is_http && routing::is_on(route, id) && routing::is_carried(route, entrypoint)
            };
            let ways = ways.iter().filter(|(route, _)| is_here(route)).map(|(_, way)| way.clone()).collect();
            let answering = wait(entrypoint.write_timeout_ms).map_or(USUAL, Duration::from_millis);
            let name = if entrypoint.name.is_empty() { id.clone() } else { entrypoint.name.clone() };
            let (all, astray) = before.entry(id).map(|known| (known.all.clone(), known.astray.clone())).unwrap_or_default();
            self.entries.insert(
                id.clone(),
                Served { name, all, astray, ways, stream, answering, is_logged: entrypoint.access_log_enabled },
            );
        }
    }

    fn link(&mut self, from: &Arc<v1::Middleware>, place: &(String, String), source: &Source<'_>) -> Result<Arc<Link>> {
        let Source { control, config, files, before, ground } = source;
        let mut missing = false;
        let mut atlas = |named: Option<&str>| {
            let path = match named {
                Some(named) => Some(files.find(named)),
                None => control.geoip(config.geoip.as_ref()).map(|(path, _)| path),
            };
            let found = path.and_then(|path| self.atlas(path, before));
            missing = found.is_none();
            found
        };
        let mut around = Around {
            atlas: &mut atlas,
            steps: control.env.traffic.steps,
            files,
            management: Management::of(&control.env, config.management.as_ref()).map_or(0, |own| own.addr.port()),
            route: &place.0,
            bots: config.waf.as_ref().and_then(|waf| waf.bot_management.as_ref()),
            own: &control.own_secret()?,
            turnstile: &control.services_at.lock().unwrap_or_else(PoisonError::into_inner).turnstile.clone(),
            scanner: config.waf.as_ref().map_or("", clamav_addr),
            ground,
        };
        let link = Link::read(from, before.links.get(place), &mut around);
        if missing {
            let id = &place.1;
            self.troubles.push(format!("middleware {id:?} has no GeoIP database, so for it every client is in the country XX"));
        }
        link
    }

    fn way(
        &mut self,
        (route, rule): (&v1::Route, Rule),
        (first, middlewares): (&First, &BTreeMap<String, Arc<v1::Middleware>>),
        source: &Source<'_>,
    ) -> Way {
        let is_stream = matches!(routing::protocol(route).as_str(), "tcp" | "udp");
        let (mut chain, mut broken) = match first {
            _ if is_stream => (Vec::new(), None),
            Ok(first) => (first.clone(), None),
            Err(why) => (Vec::new(), Some(why.clone())),
        };
        for id in &route.middlewares {
            let place = (route.id.clone(), id.clone());
            let read = middlewares.get(id).ok_or_else(|| invalid("there is none of that id"));
            let read = read.and_then(|m| self.link(m, &place, source));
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
        let (id, pool) = (route.id.clone(), self.pools.get(&route.service_id).cloned());
        let tally = self.tallies.get(&id).map(|(_, tally)| tally.clone()).unwrap_or_default();
        let option = route.tls.as_ref().map(|tls| tls.option_id.clone()).filter(|id| !id.is_empty());
        let (streams, traffic) = (Streams::of(route.stream_mode), &source.control.env.traffic);
        let streams = if streams == Streams::All && traffic.quiet_stream.is_none() && traffic.longest_stream.is_none() {
            self.troubles.push(format!(
                "every answer of route {id:?} is to be a stream, and nothing would end one: they keep the entrypoint's timeout, \
                 until GATEON_STREAM_IDLE_TIMEOUT or GATEON_STREAM_MAX_LIFETIME is set"
            ));
            Streams::None
        } else {
            streams
        };
        Way { id, rule, is_tls_only: route.tls.is_some(), option, pool, streams, chain, broken, tally }
    }
}

/// Where the gateway's own `ClamAV` is.
fn clamav_addr(waf: &v1::WafConfig) -> &str {
    let own = waf.clamav.as_ref().map(|clamav| clamav.clamav_addr.as_str());
    own.filter(|at| !at.is_empty()).unwrap_or(&waf.clamav_addr)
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
        let plan = Arc::new(Plan::read(changes, self, &before));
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
