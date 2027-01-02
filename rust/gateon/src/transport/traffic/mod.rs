// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The requests that come to an entrypoint: which route takes each, and what
//! it and its answer look like on the way through.

use std::cell::{Cell, RefCell};
use std::net::IpAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use beerus::Level;
use kinetio::time::sleep;
use kinetio_http::stream::{BodyReader, ResponseWriter};
use kinetio_http::{HeaderList, Method, Request, Response, Service, StatusCode, Version};

use self::chain::Passage;
use self::crowd::Crowd;
use self::diary::Diary;
use self::draft::Draft;
use self::ears::Ears;
use self::encoders::{Encoders, Reads};
use self::keep::Keeper;
use self::notes::refused;
use self::outlet::{After, Head, Outlet};
use self::reply::{Id, Said};
use self::screen::Screen;
use self::tab::{Counted, Stop, Tab};
use super::caller;
use crate::config;
use crate::data::upstream::{Limits, Upstream};
use crate::domain::cause::Cause;
use crate::domain::path::{Path, Refused};
use crate::domain::policy::Change;
use crate::domain::rule::Asked;
use crate::domain::secret;
use crate::domain::threat::{Finding, Outcome, Severity};
use crate::domain::{forward, onward, target};
use crate::usecase::{
    Bounds, Busy, Control, Door, Forwarder, Gone, Incoming, Listener, Over, Plan, Pool, Sink, Store, Taken, Trouble, Way,
};

mod asking;
#[cfg(test)]
mod asking_tests;
#[cfg(test)]
mod backend_tests;
#[cfg(test)]
mod body_tests;
mod chain;
mod challenge;
mod crowd;
mod diary;
#[cfg(test)]
mod diary_tests;
mod draft;
mod ears;
mod encoders;
#[cfg(test)]
mod feed_tests;
mod filter;
#[cfg(test)]
mod fix_tests;
#[cfg(test)]
mod guard_tests;
mod guards;
#[cfg(test)]
mod host_tests;
#[cfg(test)]
mod identity_tests;
mod keep;
#[cfg(test)]
mod ledger_tests;
mod login;
#[cfg(test)]
mod look_back_tests;
mod notes;
#[cfg(test)]
mod opinion_tests;
mod outlet;
#[cfg(test)]
mod plugin_tests;
mod plugins;
mod queries;
#[cfg(test)]
mod quic_client;
#[cfg(test)]
mod quic_tests;
mod reply;
mod schemas;
mod screen;
#[cfg(test)]
mod sight_tests;
#[cfg(test)]
mod slow_tests;
#[cfg(test)]
mod socket_tests;
#[cfg(test)]
mod store_tests;
#[cfg(test)]
mod stream_tests;
mod tab;
#[cfg(test)]
mod tab_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tls_tests;
mod traced;
#[cfg(test)]
mod traced_tests;
#[cfg(test)]
mod trap_tests;
mod traps;
#[cfg(test)]
mod upload_tests;
mod uploads;
#[cfg(test)]
mod wall_tests;
mod walls;

/// The most connections to one backend that a core keeps for later.
const MOST_KEPT: usize = 256;
/// How long it keeps one.
const KEPT_FOR: Duration = Duration::from_secs(60);

/// For a service without a backend that could answer.
const NO_BACKEND: &str = "no healthy targets available for service\n";

/// What the gateway itself answers on an entrypoint.
const PROBES: [&str; 3] = ["/healthz", "/readyz", "/grpc.health.v1.Health/Check"];

/// What the entrypoints of one core share.
pub struct Traffic {
    control: Arc<Control>,
    forwarder: Forwarder,
    /// What it knows together with the other nodes.
    store: Rc<Store>,
    plan: RefCell<Arc<Plan>>,
    /// Where the names of this core's requests go on from.
    names: Cell<u64>,
    encoders: Encoders,
    /// Whom and what this core has served.
    crowd: Crowd,
    /// How many requests there were since one was written down.
    unwritten: Cell<u32>,
    /// How many are kept busy with nonsense.
    teased: Rc<Cell<usize>>,
    /// What it noted of them.
    notebook: traced::Notebook,
}

impl Traffic {
    /// Serves what `control` says.
    pub fn new(control: Arc<Control>) -> Self {
        let env = control.env();
        let forwarder = Forwarder::new(limits(&control), control.logger(), env.traffic.quiet_stream, env.traffic.longest_stream);
        let plan = control.plan();
        let store = Rc::new(Store::new(control.clone()));
        store.aim(plan.redis.as_ref());
        let most = env.traffic.most_brotli.unwrap_or_else(|| match control.tier().as_str() {
            "minimal" => 8,
            "enterprise" => 128,
            _ => 32,
        });
        let encoders = Encoders::new(most.div_ceil(env.workers.max(1)));
        let start = secret::random::<8>().map_or_else(|_| u64::from(std::process::id()), u64::from_ne_bytes);
        Self {
            control,
            forwarder,
            store,
            plan: RefCell::new(plan),
            names: Cell::new(start),
            encoders,
            crowd: Crowd::default(),
            unwritten: Cell::new(0),
            teased: Rc::default(),
            notebook: traced::Notebook::default(),
        }
    }

    /// What it serves for.
    pub fn control(&self) -> &Arc<Control> {
        &self.control
    }

    /// Closes the connections nobody needs, and hands over what was counted.
    pub fn sweep(&self) {
        self.forwarder.sweep();
        self.control.hear(self.crowd.hand_over());
        self.hand_traces_over();
    }

    /// Whether a request is one of those that are written down: one in so
    /// many, as the environment has it.
    fn is_sampled(&self) -> bool {
        let Some(rate) = self.control.env().traffic.one_line_in else { return false };
        let count = self.unwritten.get() + 1;
        self.unwritten.set(if count >= rate { 0 } else { count });
        count >= rate
    }

    /// A name no other request has. It is no secret, and nothing is asked of
    /// the system for it.
    fn name(&self) -> u64 {
        // SplitMix64: every state comes once, and so does every result.
        let state = self.names.get().wrapping_add(0x9e37_79b9_7f4a_7c15);
        self.names.set(state);
        let mixed = (state ^ (state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    /// The plan in force. One that is current costs a look at a counter.
    fn plan(&self) -> Arc<Plan> {
        let plan = self.plan.borrow().clone();
        if self.control.is_current(&plan) {
            return plan;
        }
        let plan = self.control.plan();
        self.forwarder.set_limits(limits(&self.control));
        self.store.aim(plan.redis.as_ref());
        self.plan.replace(plan.clone());
        plan
    }

    /// Where what is no HTTP and comes from there goes, if it may.
    pub fn stream(&self, door: &Door, from: IpAddr) -> Option<Arc<Way>> {
        let (from, plan) = (from.to_canonical(), self.plan());
        let way = plan.entry(&door.id)?.stream.clone()?;
        (self.fence(&plan, from, || None).is_none() && way.admits(from)).then_some(way)
    }

    /// Why `client` is turned away whatever it wants, if it is.
    fn fence(&self, plan: &Plan, client: IpAddr, print: impl FnOnce() -> Option<String>) -> Option<Fence> {
        if self.control.is_banned(client) {
            return Some(Fence::Trapped);
        }
        if self.control.is_barred(client, print) {
            return Some(Fence::Blocked);
        }
        if plan.turns_listed_away && self.control.is_listed(client) {
            return Some(Fence::Listed);
        }
        let (list, atlas) = plan.fence.as_ref()?;
        (!guards::admits(list, atlas.as_deref(), client)).then_some(Fence::Abroad)
    }

    /// The same for the dashboard.
    fn fenced(&self, why: Fence, client: IpAddr) -> Finding {
        let out = |details: &str| Finding { score: 0.0, ..refused("ip_mitigation", "threat_intel", Severity::High, details) };
        match why {
            Fence::Trapped => out("It is turned away for a while, for it walked into a trap."),
            Fence::Blocked => out("It is turned away by a block."),
            Fence::Listed => out("It is turned away, for its address is on an IP reputation feed."),
            Fence::Abroad => {
                let plan = self.plan();
                guards::abroad(plan.fence.as_ref().and_then(|(_, atlas)| atlas.as_deref()), client)
            }
        }
    }

    /// The connections to the backends.
    pub fn upstream(&self) -> &Upstream {
        self.forwarder.upstream()
    }

    /// An entrypoint's service. What is the management API's to answer goes
    /// to `gate`.
    pub fn serve<S: Service>(self: &Rc<Self>, door: Door, gate: S) -> impl Service + use<S> {
        Entrance { traffic: self.clone(), door, gate }
    }
}

/// Why somebody is turned away whatever they want.
#[derive(Clone, Copy)]
enum Fence {
    /// They walked into a trap.
    Trapped,
    /// Somebody blocked them.
    Blocked,
    /// A list of malicious addresses names them.
    Listed,
    /// Nobody may come from where they are.
    Abroad,
}

/// How the connections to the backends are kept.
pub fn limits(control: &Control) -> Limits {
    let transport = control.transport();
    let set = |value: i32| usize::try_from(value).ok().filter(|value| *value > 0);
    let workers = control.env().workers.max(1);
    let (at_once, patience) = control.room_at_backends();
    Limits {
        at_once,
        patience,
        // The setting is for the gateway, and each core has its share.
        most: set(transport.max_idle_conns_per_host).map_or(MOST_KEPT, |all| all.div_ceil(workers)),
        in_all: set(transport.max_idle_conns).map(|all| all.div_ceil(workers)),
        idle: set(transport.idle_conn_timeout_seconds).map_or(KEPT_FOR, |s| Duration::from_secs(s as u64)),
        may_be_link_local: control.env().link_local_targets,
    }
}

/// What a route that cannot be served answers.
const NOT_AVAILABLE: &str = "this route is not available\n";

/// What is answered when the backend has enough to do.
const BUSY: &str = "service busy, retry shortly\n";

/// What is answered to who shook hands for another host, which may ask for
/// less.
const MISDIRECTED: &str = "Misdirected Request\n";

/// What is answered to who comes without TLS and has to.
const HTTPS_ONLY: &str = "HTTPS required";

/// What is answered to who asks for more than one client may.
fn too_many(over: Over, id: Id<'_>) -> Said {
    let said = |why: &str| Said::json(StatusCode::TOO_MANY_REQUESTS, id, why);
    match over {
        Over::AtOnce => said("too many connections from this IP").because(Cause::Client),
        Over::TooFast(wait) => said("too many requests").because(Cause::Rate).with("Retry-After", chain::seconds(wait)),
    }
}

fn misdirected() -> Said {
    Said::text(StatusCode::from_u16(421).unwrap_or(StatusCode::BAD_REQUEST), MISDIRECTED).because(Cause::Misdirected)
}

/// A route that takes a request.
///
/// # Errors
/// What is answered where there is none.
fn open(way: Option<&Arc<Way>>, is_secure: bool, is_met: impl Fn(&str) -> bool) -> Result<&Way, Said> {
    let way = way.ok_or_else(|| Said::text(StatusCode::NOT_FOUND, "404 page not found\n").because(Cause::Unrouted))?;
    if way.is_tls_only && !is_secure {
        return Err(Said::text(StatusCode::FORBIDDEN, HTTPS_ONLY).because(Cause::Plain));
    }
    if way.option.as_deref().is_some_and(|option| !is_met(option)) {
        // A browser comes again over a connection of its own.
        return Err(misdirected());
    }
    if way.broken.is_some() {
        return Err(Said::text(StatusCode::SERVICE_UNAVAILABLE, NOT_AVAILABLE).because(Cause::Broken));
    }
    Ok(way)
}

/// How long a request waits before it is sent again, the first time.
const AGAIN: Duration = Duration::from_millis(100);
/// The longest it waits.
const LONGEST_WAIT: Duration = Duration::from_secs(2);

/// An answer that the client does not get when it says that the service is
/// not there, as long as it can be asked again.
struct Trial<'a, 'b> {
    outlet: &'a mut Outlet<'b>,
    screen: &'a mut Screen<'b>,
    may_fail: bool,
    has_failed: bool,
}

impl Sink for Trial<'_, '_> {
    fn begin(&mut self, status: StatusCode, headers: HeaderList, length: Option<u64>) {
        self.has_failed = !self.may_fail && matches!(status.as_u16(), 502..=504);
        if !self.has_failed {
            self.screen.begin(Head { status, headers, length }, self.outlet);
        }
    }

    async fn write(&mut self, piece: &mut Vec<u8>) -> Result<(), Gone> {
        if self.has_failed { Err(Gone) } else { self.screen.write(piece, self.outlet).await }
    }
}

/// Sends a request on to where TLS is spoken. Not for good: a browser keeps
/// that, and the setting could not be taken back. It is asked there in the
/// same way, and a form is sent again and not forgotten.
fn sent_on(req: &Request<'_>, port: u16) -> Said {
    match onward::address(req.header("host").unwrap_or_default(), req.path(), req.query(), port) {
        Some(to) => Said::nothing(StatusCode::TEMPORARY_REDIRECT).with("Location", to),
        None => Said::text(StatusCode::FORBIDDEN, HTTPS_ONLY).because(Cause::Plain),
    }
}

struct Entrance<S> {
    traffic: Rc<Traffic>,
    door: Door,
    gate: S,
}

fn first<'a>(req: &Request<'a>, name: &str) -> Option<&'a str> {
    req.headers().iter().find(|h| h.name.eq_ignore_ascii_case(name)).and_then(|h| std::str::from_utf8(h.value).ok())
}

fn host_of(req: &Request<'_>) -> String {
    let host = req.header("host").unwrap_or_default();
    target::split(host).map_or(host, |(name, _)| name).to_owned()
}

fn is_api(path: &str) -> bool {
    path == super::gate::METRICS || path.starts_with("/v1/") || path.starts_with("/gateon.v1.")
}

impl<S: Service> Entrance<S> {
    /// Whether the management API answers here at all.
    fn is_open(&self, host: &str) -> bool {
        let (env, config) = (self.traffic.control.env(), self.traffic.control.config());
        config::is_public(env, config.management.as_ref())
            && (env.management.is_public
                || config.management.as_ref().is_some_and(|m| {
                    m.allow_public_management || m.allowed_hosts.iter().any(|allowed| allowed.eq_ignore_ascii_case(host))
                }))
    }

    /// Whether the gateway itself answers a request, and no route.
    fn is_gates(&self, req: &Request<'_>, path: &Path<'_>, way: Option<&Arc<Way>>) -> bool {
        if way.is_none() && PROBES.contains(&&*path.routed) {
            return true;
        }
        (way.is_none() || is_api(&path.routed)) && self.is_open(&host_of(req))
    }

    fn choose<'p>(&self, plan: &'p Plan, req: &Request<'_>, path: &Path<'_>) -> Option<&'p Arc<Way>> {
        let host = req.header("host").unwrap_or_default();
        let host = target::split(host).map_or(host, |(name, _)| name);
        let header = |name: &str| first(req, name);
        let asked = Asked { method: req.method().as_str(), host, path: &path.routed, header: &header };
        plan.entry(&self.door.id)?.choose(&asked)
    }

    fn is_ours(&self, req: &Request<'_>) -> bool {
        if self.is_unmet(req) || self.onward(req).is_some() || self.proof(req).is_some() {
            return false;
        }
        let Ok(path) = Path::read(req.path()) else { return false };
        if self.traffic.plan().decoys.caught(&path.routed, |name| first(req, name)).is_some() {
            return false;
        }
        let is_likely = PROBES.contains(&&*path.routed)
            || config::is_public(self.traffic.control.env(), self.traffic.control.config().management.as_ref());
        is_likely && self.is_gates(req, &path, self.choose(&self.traffic.plan(), req, &path))
    }

    /// The path of a request that can be served, or what to answer.
    fn read<'a>(req: &Request<'a>) -> Result<Path<'a>, (u16, &'static str)> {
        if !req.header("host").is_none_or(forward::is_host) {
            return Err((400, "400 Bad Request: malformed Host header"));
        }
        if req.header("expect").is_some_and(|e| !e.trim().eq_ignore_ascii_case("100-continue")) {
            return Err((417, "Expectation Failed\n"));
        }
        Path::read(req.path()).map_err(|refused| match refused {
            Refused::Ambiguous => (400, "Bad Request: ambiguous path\n"),
            Refused::Malformed => (400, "Bad Request: malformed path\n"),
        })
    }

    /// What a certificate authority is answered that looks whether a host is
    /// ours.
    fn proof(&self, req: &Request<'_>) -> Option<String> {
        let is_read = matches!(req.method(), Method::Get | Method::Head);
        let control = &self.traffic.control;
        req.path()
            .starts_with("/.")
            .then(|| control.proof(&self.traffic.plan(), &host_of(req), req.path()))
            .flatten()
            .filter(|_| is_read)
    }

    /// The port a request is sent on to, for it came without TLS and the
    /// settings want it with that. One that had it up to a proxy in front is
    /// where it should be: it would come back the same way forever.
    fn onward(&self, req: &Request<'_>) -> Option<u16> {
        let port = self.door.onward?;
        let is_wanted = self.traffic.control.config().tls.as_ref().is_some_and(|tls| tls.auto_redirect);
        (is_wanted && !self.is_secure(req)).then_some(port)
    }

    /// Whether its connection was made on no terms at all: it greeted a host
    /// as a certificate authority does, which is asked for nothing. It might
    /// have had to show a certificate.
    fn is_unmet(&self, req: &Request<'_>) -> bool {
        self.door.is_tls && draft::met(req).is_none()
    }

    /// Why who sends it is turned away whatever it is, if they are.
    fn fence(&self, req: &Request<'_>) -> Option<Fence> {
        let client = caller::address(req, &self.traffic.control);
        let print = || Some(draft::print(req, &self.traffic.control));
        self.traffic.fence(&self.traffic.plan(), client, print)
    }

    /// The path of a request that somebody other than a route answers, if
    /// none of them does, and its place among those of its client.
    ///
    /// # Errors
    /// What it is answered.
    fn arrive<'a>(&self, (req, id): (&Request<'a>, Id<'_>), plan: &Plan) -> Result<(Path<'a>, Option<Busy<'_>>), Said> {
        if self.is_unmet(req) {
            return Err(misdirected());
        }
        // Before anything else: an authority looks from where it likes, and
        // without TLS.
        if let Some(proof) = self.proof(req) {
            return Err(Said::text(StatusCode::OK, proof));
        }
        let client = || caller::address(req, &self.traffic.control);
        if let Some(why) = self.fence(req) {
            self.traffic.witness(self.traffic.fenced(why, client()), req, (client(), ""));
            let cause = if matches!(why, Fence::Abroad) { Cause::Abroad } else { Cause::Blocked };
            return Err(Said::text(StatusCode::FORBIDDEN, "Forbidden\n").because(cause));
        }
        let path = Self::read(req).map_err(|(status, why)| {
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST);
            Said::text(status, why).because(Cause::Malformed)
        })?;
        if let Some(port) = self.onward(req) {
            return Err(sent_on(req, port));
        }
        if let Some(what) = plan.decoys.caught(&path.routed, |name| first(req, name)) {
            let (said, finding) = self.traffic.decoyed(req, client(), (&plan.decoys, &what));
            self.traffic.witness(finding, req, (client(), ""));
            return Err(said.because(Cause::Trap));
        }
        self.traffic.control.take_request(client()).map(|open| (path, open)).map_err(|over| {
            if matches!(over, Over::TooFast(_)) {
                let why = "It sent more requests than one client may.";
                self.traffic.witness(refused("rate_limit", "abuse", Severity::Medium, why), req, (client(), ""));
            }
            too_many(over, id)
        })
    }

    /// What tells a client of HTTP/3, if it came another way. A backend speaks
    /// of its own ports, and not of this one's; the operator may say else.
    fn advert(&self, req: &Request<'_>) -> Option<After<'_>> {
        let quic = self.door.quic.as_deref().filter(|quic| quic.is_open() && req.version() != Version::Http3)?;
        Some(After::Named("Alt-Svc", &quic.advert))
    }

    async fn carry(&self, req: &Request<'_>, body: BodyReader, answer: ResponseWriter) {
        let plan = self.traffic.plan();
        let entry = plan.entry(&self.door.id);
        let mut counted = Counted::new(req, entry, &self.traffic.crowd);
        self.traffic.may_trace(&plan, &mut counted.tab);
        let (tab, id) = (&counted.tab, Id::of(req, || self.traffic.name()));
        let diary = Diary::new(&self.traffic, (req, id), tab, entry);
        let outlet = |mut after: Vec<_>| {
            after.extend(self.advert(req));
            Outlet::new((id, req.method() == Method::Head), answer, &self.traffic.encoders, tab, after)
        };
        let (path, _open) = match self.arrive((req, id), &plan) {
            Ok(arrived) => arrived,
            Err(said) => {
                counted.from(caller::address(req, &self.traffic.control));
                return outlet(Vec::new()).say(said).await;
            }
        };
        let way = self.choose(&plan, req, &path);
        tab.reach(Stop::Chosen);
        way.into_iter().for_each(|way| {
            diary.take(way);
            counted.take(&way.tally, self.traffic.crowd.place(req.header("host").unwrap_or_default(), &path.routed))
        });
        let is_secure = self.is_secure(req);
        // Where a proxy ended TLS, it was for that to ask for more.
        let is_met = |option: &str| !self.door.is_tls || plan.secured.is_met(option, draft::met(req));
        let way = match open(way, is_secure, is_met) {
            Ok(open) => open,
            Err(said) => {
                counted.from(caller::address(req, &self.traffic.control));
                return outlet(Vec::new()).say(said).await;
            }
        };
        let mut draft = Draft::new(req, path, &self.traffic.control);
        (draft.is_secure, draft.id) = (is_secure, id);
        draft.claim(way.pool.as_deref());
        counted.from(draft.client);
        let body = Incoming::new(body, self.traffic.control.env().traffic.most_body, self.door.reading).kept_in(&tab.samples);
        let mut passage = Passage::new((&self.traffic, tab), req, draft, body);
        passage.bait(&plan);
        tab.reach(Stop::Entered);
        if let Err(said) = passage.enter(&way.chain).await {
            outlet(std::mem::take(&mut passage.after)).without_service().say(said).await;
            return self.note(&passage, &way.id);
        }
        let answering = entry.map_or(KEPT_FOR, |entry| entry.answering);
        let outlet = outlet(std::mem::take(&mut passage.after));
        self.answer(&mut passage, way.pool.as_deref(), Bounds { answering, streams: way.streams }, (&way.id, outlet)).await;
        self.note(&passage, &way.id);
    }

    /// Answers from what is kept, or from the backend.
    async fn answer(
        &self,
        passage: &mut Passage<'_>,
        pool: Option<&Pool>,
        bounds: Bounds,
        (route, mut outlet): (&str, Outlet<'_>),
    ) {
        // Only who gets through learns that.
        let Some(pool) = pool else {
            return outlet.say(Said::text(StatusCode::SERVICE_UNAVAILABLE, NO_BACKEND).because(Cause::Down)).await;
        };
        if let Some((cache, key)) = passage.cache.and_then(|cache| Some((cache, keep::key(passage.req, &passage.draft)?))) {
            let is_head = passage.draft.method() == "HEAD";
            let (own, found);
            let stored = if let Some(name) = &cache.shared {
                found = self.traffic.store.kept(name, &key).await;
                found.as_ref()
            } else {
                own = cache.get(&key);
                own.as_deref()
            };
            passage.tab.kept.set(Some(stored.is_some()));
            if let Some(stored) = stored {
                return keep::give(stored, outlet.without_service(), is_head).await;
            }
            // One answer has to do for every client.
            passage.draft.set("Accept-Encoding", Change::Remove);
            if !is_head {
                outlet.keep_in(Keeper::new((cache, &self.traffic.store), key, passage.is_guarded));
            }
        }
        if let Some(accepted) = passage.draft.header("accept-encoding").filter(|_| !passage.eyes.is_empty()) {
            // What is packed in another way could not be read.
            let has_gzip = Reads::of(accepted).has_gzip();
            passage.draft.set("Accept-Encoding", if has_gzip { Change::Set("gzip".to_owned()) } else { Change::Remove });
        }
        match passage.repeats().await {
            Ok(attempts) => self.pass(pool, passage, (bounds, attempts), (route, outlet)).await,
            Err(said) => outlet.without_service().say(said).await,
        }
    }

    async fn pass(&self, pool: &Pool, passage: &mut Passage<'_>, limits: (Bounds, u32), (route, mut outlet): (&str, Outlet<'_>)) {
        let (bounds, mut left) = limits;
        let mut screen = Screen::new(std::mem::take(&mut passage.eyes));
        passage.tab.is_forwarded.set(true);
        passage.tab.reach(Stop::Passed);
        let Passage { draft, body, told, ears, req, is_answered, tab, .. } = passage;
        let ears = (!ears.is_empty()).then(|| Ears::new(&self.traffic, req, draft, ears, route));
        let listener = ears.as_ref().map(|ears| -> &dyn Listener { ears });
        let passing = draft.passing(pool, bounds, listener);
        let mut wait = AGAIN;
        let trouble = loop {
            left -= 1;
            let mut trial = Trial { outlet: &mut outlet, screen: &mut screen, may_fail: left == 0, has_failed: false };
            let done = self.traffic.forwarder.pass(pool, &passing, body, &mut trial).await;
            let has_failed = trial.has_failed || matches!(done, Err(Trouble::Lost(_) | Trouble::Unreached | Trouble::Silent));
            let done = match done {
                Ok(trailers) => screen.finish(&mut outlet).await.map(|()| trailers).map_err(|Gone| Trouble::Left),
                Err(trouble) => Err(trouble),
            };
            tab.reach(Stop::Answered);
            match done {
                _ if has_failed && left > 0 && !outlet.has_begun() => {}
                Ok(trailers) => {
                    told.append(std::mem::take(&mut screen.told));
                    *is_answered = true;
                    if tab.again.get().is_some() {
                        tab.again.set(Some(!matches!(tab.status.get(), 502..=504)));
                    }
                    return outlet.finish(trailers).await;
                }
                Err(trouble) => break trouble,
            }
            sleep(wait).await;
            tab.again.set(Some(false));
            body.rewind();
            wait = (wait * 2).min(LONGEST_WAIT);
        };
        told.append(std::mem::take(&mut screen.told));
        failed(&trouble, draft, (&screen, tab), outlet).await;
    }

    /// Writes down what came of a request, where the route asks for that.
    fn note(&self, passage: &Passage<'_>, route: &str) {
        let status = passage.tab.status.get();
        passage.told.write(&self.traffic, passage.req, (passage.draft.client, route));
        if let Some(bits) = passage.body.is_noise() {
            let about: [(&str, &dyn std::fmt::Display); 3] =
                [("client", &passage.draft.client), ("path", &passage.req.path()), ("bits_per_byte", &bits)];
            self.traffic.control.log_of_request(Level::Warn, "what says to be a text is as even as noise", &about);
            let why = format!("It says to send a text, and what it sent is as even as noise: {bits:.2} bits for a byte.");
            let odd = refused("high_entropy_payload", "advanced", Severity::Medium, why);
            let odd = Finding { outcome: Outcome::Detected, ..odd };
            self.traffic.witness(odd, passage.req, (passage.draft.client, route));
        }
        self.learn(passage, route, status);
        self.traffic.look_back(passage, route);
    }

    /// Learns from a request that the backend itself answered, and did not
    /// refuse: only that is one the application takes.
    fn learn(&self, passage: &Passage<'_>, route: &str, status: u16) {
        let Some(lesson) = passage.lesson.filter(|_| passage.is_answered && (200..400).contains(&status)) else { return };
        let (req, query) = (passage.req, passage.req.query().unwrap_or_default());
        let path = (req.path(), &*passage.draft.path.routed);
        let taken = Taken { route, method: passage.draft.method(), path, query };
        self.traffic.control.learn(lesson, &taken, req.headers().iter().map(|header| (header.name, header.value)));
    }

    fn is_secure(&self, req: &Request<'_>) -> bool {
        self.door.is_tls || caller::is_secure(req, &self.traffic.control)
    }
}

/// Ends an answer that did not come, or not whole.
async fn failed(trouble: &Trouble, draft: &Draft<'_>, (screen, tab): (&Screen<'_>, &Tab), mut outlet: Outlet<'_>) {
    let refusal = screen.refusal();
    tab.cause.set(Some(match trouble {
        _ if refusal.is_some() => Cause::Leak,
        Trouble::NoBackend | Trouble::Lost(_) | Trouble::Unreached => Cause::Down,
        Trouble::Silent | Trouble::Late => Cause::Silent,
        Trouble::Full => Cause::Full,
        Trouble::Ended(_) => Cause::Socket,
        Trouble::TooLarge => Cause::Large,
        Trouble::Slow => Cause::Slow,
        Trouble::Garbled => Cause::Malformed,
        Trouble::Left => Cause::Left,
    }));
    if let Trouble::Ended(code) = *trouble {
        return outlet.hang_up(code).await;
    }
    if outlet.has_begun() {
        return outlet.abort();
    }
    if let Some(said) = refusal {
        return outlet.say(said).await;
    }
    if matches!(trouble, Trouble::TooLarge | Trouble::Slow | Trouble::Garbled | Trouble::Left | Trouble::Full) {
        outlet = outlet.without_service();
    }
    let said = match trouble {
        Trouble::NoBackend => Said::text(StatusCode::SERVICE_UNAVAILABLE, NO_BACKEND),
        Trouble::Full => Said::text(StatusCode::SERVICE_UNAVAILABLE, BUSY).with("Retry-After", "1"),
        Trouble::Lost(_) | Trouble::Unreached => Said::nothing(StatusCode::BAD_GATEWAY),
        Trouble::Silent | Trouble::Late | Trouble::Ended(_) => Said::nothing(StatusCode::GATEWAY_TIMEOUT),
        Trouble::TooLarge | Trouble::Slow | Trouble::Garbled | Trouble::Left => chain::no_body(trouble, draft),
    };
    outlet.say(said).await;
}

impl<S: Service> Service for Entrance<S> {
    /// Only what the gateway itself answers comes whole.
    async fn call(&self, req: Request<'_>) -> Response {
        let advert = self.advert(&req);
        let answer = self.gate.call(req).await;
        match advert {
            Some(After::Named(name, value)) => answer.header(name.to_owned(), value.to_owned()),
            _ => answer,
        }
    }

    fn is_stream(&self, req: &Request<'_>) -> bool {
        !self.is_ours(req) || self.gate.is_stream(req) || self.fence(req).is_some()
    }

    async fn call_stream(&self, req: Request<'_>, body: BodyReader, answer: ResponseWriter) {
        if self.is_ours(&req) && self.fence(&req).is_none() {
            return self.gate.call_stream(req, body, answer).await;
        }
        self.carry(&req, body, answer).await;
    }
}
