// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The requests that come to an entrypoint: which route takes each, and what
//! it and its answer look like on the way through.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use kinetio_http::stream::{BodyReader, ResponseWriter};
use kinetio_http::{Request, Response, Service, StatusCode};

use self::draft::Draft;
use self::outlet::Outlet;
use self::reply::{Id, refuse, say, silent};
use super::caller;
use crate::config;
use crate::data::upstream::{Limits, Upstream};
use crate::domain::path::{Path, Refused};
use crate::domain::policy::Work;
use crate::domain::rule::Asked;
use crate::domain::secret;
use crate::domain::{forward, target};
use crate::usecase::{Control, Door, Forwarder, Passing, Plan, Pool, Trouble, Way};

mod draft;
mod outlet;
mod reply;

/// The most connections to one backend that a core keeps for later.
const MOST_KEPT: usize = 256;
/// How long it keeps one.
const KEPT_FOR: Duration = Duration::from_secs(60);

/// The most a request's body may hold, where the route does not say.
const MOST_BODY: u64 = 10 * 1024 * 1024;
/// For a service without a backend that could answer.
const NO_BACKEND: &str = "no healthy targets available for service\n";

/// What the gateway itself answers on an entrypoint.
const PROBES: [&str; 3] = ["/healthz", "/readyz", "/grpc.health.v1.Health/Check"];

/// What the entrypoints of one core share.
pub struct Traffic {
    control: Arc<Control>,
    forwarder: Forwarder,
    plan: RefCell<Arc<Plan>>,
    /// Where the names of this core's requests go on from.
    names: Cell<u64>,
}

impl Traffic {
    /// Serves what `control` says.
    pub fn new(control: Arc<Control>) -> Self {
        let env = control.env();
        let forwarder = Forwarder::new(limits(&control), control.logger(), env.traffic.quiet_stream, env.traffic.longest_stream);
        let plan = RefCell::new(control.plan());
        let start = secret::random::<8>().map_or_else(|_| u64::from(std::process::id()), u64::from_ne_bytes);
        Self { control, forwarder, plan, names: Cell::new(start) }
    }

    /// What it serves for.
    pub fn control(&self) -> &Arc<Control> {
        &self.control
    }

    /// Closes the connections nobody needs.
    pub fn sweep(&self) {
        self.forwarder.sweep();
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
        self.plan.replace(plan.clone());
        plan
    }

    /// Where what is no HTTP goes.
    pub fn stream(&self, door: &Door) -> Option<Arc<Way>> {
        self.plan().entry(&door.id)?.stream.clone()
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

/// How the connections to the backends are kept.
pub fn limits(control: &Control) -> Limits {
    let transport = control.transport();
    let set = |value: i32| usize::try_from(value).ok().filter(|value| *value > 0);
    let workers = control.env().workers.max(1);
    Limits {
        // The setting is for the gateway, and each core has its share.
        most: set(transport.max_idle_conns_per_host).map_or(MOST_KEPT, |all| all.div_ceil(workers)),
        idle: set(transport.idle_conn_timeout_seconds).map_or(KEPT_FOR, |s| Duration::from_secs(s as u64)),
        may_be_link_local: control.env().link_local_targets,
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

    fn choose(&self, plan: &Plan, req: &Request<'_>, path: &Path<'_>) -> Option<Arc<Way>> {
        let host = req.header("host").unwrap_or_default();
        let host = target::split(host).map_or(host, |(name, _)| name);
        let header = |name: &str| first(req, name);
        let asked = Asked { method: req.method().as_str(), host, path: &path.routed, header: &header };
        plan.entry(&self.door.id)?.choose(&asked).cloned()
    }

    fn is_ours(&self, req: &Request<'_>) -> bool {
        let Ok(path) = Path::read(req.path()) else { return false };
        let is_likely = PROBES.contains(&&*path.routed)
            || config::is_public(self.traffic.control.env(), self.traffic.control.config().management.as_ref());
        is_likely && self.is_gates(req, &path, self.choose(&self.traffic.plan(), req, &path).as_ref())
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

    async fn carry(&self, req: &Request<'_>, body: BodyReader, answer: ResponseWriter) {
        let id = Id::of(req, || self.traffic.name());
        let path = match Self::read(req) {
            Ok(path) => path,
            Err((status, why)) => {
                let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST);
                return say(answer, id, status, why).await;
            }
        };
        let plan = self.traffic.plan();
        let Some(way) = self.choose(&plan, req, &path) else {
            return say(answer, id, StatusCode::NOT_FOUND, "404 page not found\n").await;
        };
        if way.is_tls_only && !self.is_secure(req) {
            return say(answer, id, StatusCode::FORBIDDEN, "HTTPS required").await;
        }
        if way.broken.is_some() {
            return say(answer, id, StatusCode::SERVICE_UNAVAILABLE, "this route is not available\n").await;
        }
        let Some(pool) = &way.pool else {
            return say(answer, id, StatusCode::SERVICE_UNAVAILABLE, NO_BACKEND).await;
        };
        let mut draft = Draft::new(req, path, &self.traffic.control);
        (draft.is_secure, draft.id) = (self.is_secure(req), id);
        for policy in &way.chain {
            match &policy.work {
                Work::Headers(headers) => {
                    draft.change(&headers.request);
                    draft.answers.push(&headers.response);
                }
                // What guards a route is not passed by because it is not
                // there yet.
                _ => return say(answer, id, StatusCode::SERVICE_UNAVAILABLE, "this route is not available\n").await,
            }
        }
        let answering = plan.entry(&self.door.id).map_or(KEPT_FOR, |entry| entry.answering);
        self.pass(pool, &draft, answering, body, answer).await;
    }

    async fn pass(&self, pool: &Pool, draft: &Draft<'_>, answering: Duration, mut body: BodyReader, answer: ResponseWriter) {
        let passing = Passing {
            method: draft.method(),
            body: draft.body,
            most: MOST_BODY,
            is_upgrade: draft.is_upgrade,
            head: &|out, backend| draft.write(out, backend),
            answering,
        };
        let mut outlet = Outlet::of(draft, answer);
        let trouble = match self.traffic.forwarder.pass(pool, &passing, &mut body, &mut outlet).await {
            Ok(trailers) => return outlet.finish(trailers),
            Err(trouble) => trouble,
        };
        let Some(answer) = outlet.give_up() else { return };
        match trouble {
            Trouble::TooLarge => refuse(answer, draft.id, StatusCode::PAYLOAD_TOO_LARGE, "request body too large").await,
            Trouble::NoBackend => say(answer, draft.id, StatusCode::SERVICE_UNAVAILABLE, NO_BACKEND).await,
            Trouble::Lost(_) | Trouble::Unreached => silent(answer, draft.id, StatusCode::BAD_GATEWAY),
            Trouble::Silent => silent(answer, draft.id, StatusCode::GATEWAY_TIMEOUT),
            // When it is still there, it sent a body that is none.
            Trouble::Left => silent(answer, draft.id, StatusCode::BAD_REQUEST),
        }
    }

    fn is_secure(&self, req: &Request<'_>) -> bool {
        self.door.is_tls || caller::is_secure(req, &self.traffic.control)
    }
}

impl<S: Service> Service for Entrance<S> {
    /// Only what the gateway itself answers comes whole.
    async fn call(&self, req: Request<'_>) -> Response {
        self.gate.call(req).await
    }

    fn is_stream(&self, req: &Request<'_>) -> bool {
        !self.is_ours(req) || self.gate.is_stream(req)
    }

    async fn call_stream(&self, req: Request<'_>, body: BodyReader, answer: ResponseWriter) {
        if self.is_ours(&req) {
            return self.gate.call_stream(req, body, answer).await;
        }
        self.carry(&req, body, answer).await;
    }
}
