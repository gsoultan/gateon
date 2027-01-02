// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A request on its way through what its route has set up for it.

use std::sync::Arc;
use std::time::Duration;

use kinetio_http::{Request, StatusCode};

use super::Traffic;
use super::draft::{self, Draft};
use super::encoders::Reads;
use super::guards::{abroad, admits};
use super::notes::{Notes, refused};
use super::outlet::After;
use super::reply::Said;
use super::screen::Eye;
use super::tab::Tab;
use crate::domain::cause::Cause;
use crate::domain::claims::Claims;
use crate::domain::policy::{Change, Coding, Compress, Cors, Counted, Headers, Proto, Reroute, Transform, Work, for_anybody};
use crate::domain::rule::Asked;
use crate::domain::shown_certificate::told;
use crate::domain::threat::{Finding, Outcome, Severity};
use crate::usecase::{Busy, Cache, Held, Incoming, Lesson, Link, Memory, Noticed, Rate, Share, Trouble, Wall, Who};

/// The largest body that is held so that a request can be sent again.
const REPEATED: u64 = 1024 * 1024;
/// The largest body a text is replaced in.
const CHANGED: u64 = 10 * 1024 * 1024;

/// A request, and what it has passed.
pub struct Passage<'a> {
    /// What carries it.
    pub traffic: &'a Traffic,
    /// The request as it came.
    pub req: &'a Request<'a>,
    /// As the backend will get it.
    pub draft: Draft<'a>,
    /// Its body.
    pub body: Incoming,
    /// What is to be done with the answer.
    pub after: Vec<After<'a>>,
    /// The places it takes until it is over.
    pub busy: Vec<Busy<'a>>,
    /// How often it is sent at most.
    pub attempts: u32,
    /// Where its answer is kept.
    pub cache: Option<&'a Cache>,
    /// Whether only those get through who show who they are.
    pub is_guarded: bool,
    /// What is known of who sent it.
    pub claims: Option<Claims>,
    /// Who it is counted for, if not its address.
    pub tenant: Option<Who>,
    /// Whether it is a browser's question, for which it has no credentials
    /// yet, and a middleware of the route answers those.
    pub is_asking: bool,
    /// What is answered when none did after all.
    pub owed: Option<Said>,
    /// What is to be known of it.
    pub told: Notes,
    /// Where it is counted.
    pub tab: &'a Tab,
    /// What its body takes of the memory there is for that.
    pub share: Option<Share<'a>>,
    /// The firewalls that are to see its answer.
    pub eyes: Vec<Eye<'a>>,
    /// Those that are to read what follows, if it asks for another protocol.
    pub ears: Vec<&'a Wall>,
    /// What is learned from it, if the backend takes it.
    pub lesson: Option<&'a Lesson>,
    /// What a firewall noticed that has somebody else asked about it.
    pub noticed: Option<Noticed>,
    /// What a firewall refused, as a number.
    pub tried: Option<u64>,
    /// Whether the client has the backend's answer.
    pub is_answered: bool,
    /// What its page gets that nobody sees.
    pub lure: String,
}

pub(super) fn seconds(wait: Duration) -> String {
    (wait.as_secs() + u64::from(wait.subsec_nanos() > 0)).max(1).to_string()
}

/// What a body that cannot be had is answered.
pub fn no_body(trouble: &Trouble, draft: &Draft<'_>) -> Said {
    match trouble {
        Trouble::TooLarge => Said::json(StatusCode::PAYLOAD_TOO_LARGE, draft.id, "request body too large").because(Cause::Large),
        Trouble::Slow => Said::nothing(StatusCode::REQUEST_TIMEOUT).because(Cause::Slow),
        // Nobody reads it, unless only half of the connection is gone.
        Trouble::Left => Said::nothing(StatusCode::BAD_REQUEST).because(Cause::Left),
        _ => Said::nothing(StatusCode::BAD_REQUEST).because(Cause::Malformed),
    }
}

impl<'a> Passage<'a> {
    /// A request that has passed nothing yet.
    pub fn new((traffic, tab): (&'a Traffic, &'a Tab), req: &'a Request<'a>, draft: Draft<'a>, body: Incoming) -> Self {
        let (after, busy) = (Vec::new(), Vec::new());
        Self {
            traffic,
            req,
            draft,
            body,
            after,
            busy,
            attempts: 1,
            cache: None,
            is_guarded: false,
            claims: None,
            tenant: None,
            is_asking: false,
            owed: None,
            told: Notes::default(),
            tab,
            share: None,
            eyes: Vec::new(),
            ears: Vec::new(),
            lesson: None,
            noticed: None,
            tried: None,
            is_answered: false,
            lure: String::new(),
        }
    }

    /// Passes all of a route's middlewares.
    ///
    /// # Errors
    /// What the request is answered when it does not get through.
    pub async fn enter(&mut self, chain: &'a [Arc<Link>]) -> Result<(), Said> {
        if !chain.iter().any(|link| matches!(link.policy.work, Work::Cors(_) | Work::GrpcWeb(_))) {
            let header = |name: &str| super::first(self.req, name);
            let asked = Asked { method: self.draft.method(), host: "", path: "", header: &header };
            let ruling = header("origin").and_then(|origin| for_anybody(&origin.to_ascii_lowercase()).judge(&asked));
            self.after.push(After::Anybody(ruling));
        }
        let answers = |link: &Arc<Link>| matches!(link.policy.work, Work::Cors(Some(_)) | Work::GrpcWeb(_));
        let has = |name: &str| super::first(self.req, name).is_some();
        self.is_asking = self.draft.method() == "OPTIONS"
            && has("origin")
            && has("access-control-request-method")
            && chain.iter().any(answers);
        for link in chain {
            let cause = Cause::of(&link.policy.work);
            let done = self.pass(link).await;
            if let Some(owed) = &mut self.owed {
                owed.cause.get_or_insert(cause);
            }
            done.map_err(|said| Said { cause: said.cause.or(Some(cause)), ..said })?;
        }
        self.baited();
        self.owed.take().map_or(Ok(()), Err)
    }

    /// Passes a middleware.
    ///
    /// # Errors
    /// What the request is answered when it does not get through.
    async fn pass(&mut self, link: &'a Link) -> Result<(), Said> {
        match &link.policy.work {
            // Every route is measured, and what is written down is written at
            // the end.
            Work::Log(_) | Work::Measure(_) | Work::RequestId => {}
            Work::Path(reroute) => {
                if reroute.is_told() {
                    // The path is one of a request, and has nothing in it
                    // that a header cannot have.
                    self.draft.set("X-Replaced-Path", Change::Set(self.draft.path.sent.to_string()));
                }
                self.reroute(reroute)?;
            }
            Work::Rewrite(rewrite) => {
                rewrite.path.as_ref().map_or(Ok(()), |path| self.reroute(path))?;
                if let Some(query) = rewrite.query(self.draft.query()) {
                    self.draft.requery(query);
                }
            }
            Work::Headers(headers) => self.headers(headers),
            Work::Shield(shield) => {
                let all = shield.headers(self.draft.is_secure).into_iter().map(|(name, value)| (name, value.to_owned()));
                self.after.push(After::Set(all.collect()));
            }
            Work::Proto(proto) => self.proto(*proto),
            Work::Cors(cors) => cors.as_ref().map_or(Ok(()), |cors| self.cors(cors))?,
            Work::GrpcWeb(cors) => {
                self.cors(cors)?;
                self.grpc_web();
            }
            Work::Errors(pages) => self.after.push(After::Pages(pages)),
            Work::Transform(transform) => self.transform(transform).await?,
            Work::Compress(compress) => self.compress(compress),
            Work::Body(most) => self.limit(*most)?,
            Work::Retry(attempts) => self.attempts = self.attempts.max(*attempts),
            Work::Entropy(most) => self.measure(*most),
            _ => return self.guarded(link).await,
        }
        Ok(())
    }

    /// Passes one that asks who sends the request, or from where.
    async fn guarded(&mut self, link: &'a Link) -> Result<(), Said> {
        match (&link.policy.work, &link.memory) {
            (Work::Auth(auth), Memory::Caller(caller)) => self.sign_in(auth, caller).await?,
            (Work::Forward(how), Memory::Asked(asked)) => self.forwarded(how, asked).await?,
            (Work::Login(_), Memory::Login(login)) => self.signed_in(login).await?,
            (Work::Signature(how), Memory::Key(key)) => self.signed(how, key).await?,
            (Work::Binding(how), Memory::Key(key)) => self.bound(&how.cookie, key)?,
            (Work::Countries(countries), Memory::Atlas(atlas)) => {
                if !admits(&countries.list, atlas.as_deref(), self.draft.client) {
                    self.told.find(abroad(atlas.as_deref(), self.draft.client));
                    return Err(Said::text(StatusCode::FORBIDDEN, "Forbidden\n"));
                }
                return Ok(());
            }
            (Work::Rules(rules), Memory::Steps(steps)) => self.ruled(rules, *steps)?,
            (Work::Certificate(wanted), _) => {
                // Whatever the client says it showed.
                let shown = self.certificate().zip(draft::met(self.req));
                let told = shown.and_then(|(shown, met)| told(shown, met.is_checked, wanted));
                self.draft.set_named("X-Forwarded-Client-Cert", told.map_or(Change::Remove, Change::Set));
                return Ok(());
            }
            _ => return self.watched(link).await,
        }
        self.is_guarded = true;
        Ok(())
    }

    /// Passes one that keeps attackers and programs out.
    async fn watched(&mut self, link: &'a Link) -> Result<(), Said> {
        match (&link.policy.work, &link.memory) {
            (Work::Honeypot(traps), _) => self.unbaited(traps),
            (Work::Decoys(decoys), _) => self.undeceived(decoys),
            (Work::Tarpit(tarpit), _) => {
                self.held_up(tarpit).await;
                Ok(())
            }
            (Work::Bots(_), Memory::Porter(porter)) => self.vetted(porter),
            (Work::Pow(effort), Memory::Seal(seal)) => self.worked(effort, seal),
            (Work::Uploads(how), Memory::Inspector(inspector)) => self.inspected(how, inspector).await,
            (Work::Graphql(how), _) => self.questioned(how).await,
            (Work::Schema(_), Memory::Schema(rule)) => self.validated(rule).await,
            (Work::Module(_), Memory::Runner(runner)) => self.extended(runner).await,
            (Work::Firewall(_) | Work::Recognition(_), Memory::Wall(wall)) => self.walled(wall).await,
            (Work::Turnstile(how), Memory::People(people)) => self.personal(how, people).await,
            (Work::Rate(how), Memory::Rate(rate)) => self.counted(how.of, rate).await,
            _ => self.remembered(link),
        }
    }

    /// Passes `ratelimit`.
    async fn counted(&mut self, of: Counted, rate: &Rate) -> Result<(), Said> {
        let address = Who::address(self.draft.client);
        let who = match of {
            Counted::Address => address,
            Counted::Tenant => self.tenant.unwrap_or(address),
            Counted::Headers => draft::build(self.req, &self.traffic.control, self.draft.client, false),
            Counted::Fingerprint => draft::build(self.req, &self.traffic.control, self.draft.client, true),
        };
        let together = match &rate.shared {
            Some(name) => self.traffic.store.take(name, rate, who).await,
            None => None,
        };
        let cause = if together.is_some() { Cause::SharedRate } else { Cause::Rate };
        together.unwrap_or_else(|| rate.take(who)).map_err(|wait| {
            self.told.find(refused("rate_limit", "abuse", Severity::Medium, "It sent more requests than the route takes."));
            let said = Said::json(StatusCode::TOO_MANY_REQUESTS, self.draft.id, "too many requests").because(cause);
            said.with("Retry-After", seconds(wait))
        })
    }

    /// Passes one that remembers the requests before.
    fn remembered(&mut self, link: &'a Link) -> Result<(), Said> {
        let client = Who::address(self.draft.client);
        match (&link.policy.work, &link.memory) {
            (Work::Addresses(addresses), _) if addresses.admits(self.draft.client) => {}
            (Work::Addresses(_), _) => return Err(Said::text(StatusCode::FORBIDDEN, "Forbidden\n")),
            (Work::InFlight(_), Memory::InFlight(places)) => match places.enter(client) {
                Some(busy) => self.busy.push(busy),
                None if places.is_per_client => {
                    let why = "too many connections from this IP";
                    return Err(Said::json(StatusCode::TOO_MANY_REQUESTS, self.draft.id, why).because(Cause::Client));
                }
                None => return Err(Said::json(StatusCode::SERVICE_UNAVAILABLE, self.draft.id, "too many connections")),
            },
            (Work::Breaker(_), Memory::Breaker(breaker)) => {
                let ticket = breaker.enter().map_err(|wait| {
                    let why = "service unavailable (circuit open)";
                    Said::json(StatusCode::SERVICE_UNAVAILABLE, self.draft.id, why).with("Retry-After", seconds(wait))
                })?;
                self.after.push(After::Breaker(ticket));
            }
            (Work::Cache(_), Memory::Cache(cache)) => self.cache = Some(cache),
            // What guards a route is not passed by because it is not there
            // yet.
            _ => return Err(Said::text(StatusCode::SERVICE_UNAVAILABLE, super::NOT_AVAILABLE).because(Cause::Broken)),
        }
        Ok(())
    }

    fn reroute(&mut self, reroute: &Reroute) -> Result<(), Said> {
        let refused = |_| Said::text(StatusCode::BAD_REQUEST, "Bad Request: ambiguous path\n");
        reroute.apply(&self.draft.path.sent).map_or(Ok(()), |to| self.draft.reroute(&to)).map_err(refused)
    }

    fn headers(&mut self, headers: &'a Headers) {
        self.draft.change(&headers.request);
        self.after.push(After::Change(&headers.response));
        if let Some(value) = headers.transport_security.as_ref().filter(|_| self.draft.is_secure || headers.is_forced) {
            self.after.push(After::Set(vec![("Strict-Transport-Security", value.clone())]));
        }
    }

    fn proto(&mut self, proto: Proto) {
        let said = || super::first(self.req, "x-forwarded-proto").and_then(|all| all.split(',').next());
        self.draft.is_secure = match proto {
            Proto::Found => self.draft.is_secure,
            Proto::Believed => said().map_or(self.draft.is_secure, |scheme| scheme.trim().eq_ignore_ascii_case("https")),
            Proto::Https => true,
            Proto::Http => false,
        };
    }

    fn cors(&mut self, cors: &Cors) -> Result<(), Said> {
        let header = |name: &str| super::first(self.req, name);
        let ruling = cors.judge(&Asked { method: self.draft.method(), host: "", path: "", header: &header });
        let is_refused = ruling.as_ref().is_some_and(|ruling| ruling.refusal.is_some());
        if let Some(finding) = is_refused.then(|| self.other_site()).flatten() {
            self.told.find(finding);
        }
        match ruling {
            Some(ruling) if ruling.is_preflight => Err(ruling
                .headers
                .into_iter()
                .fold(Said::nothing(StatusCode::NO_CONTENT), |said, (name, value)| said.with(name, value))),
            ruling => {
                let is_for_all = cors.origins.iter().any(|origin| origin == "*");
                // Another client may have an origin, and gets another answer.
                let varies = || if is_for_all { Vec::new() } else { vec![("Vary", "Origin".to_owned())] };
                self.after.push(After::Cors(ruling.map_or_else(varies, |ruling| ruling.headers)));
                Ok(())
            }
        }
    }

    /// A page of another site asks, which may not read the answer. It gets
    /// one, and the browser keeps it.
    fn other_site(&self) -> Option<Finding> {
        let origin = super::first(self.req, "origin").filter(|origin| !origin.is_empty())?;
        let is_own = origin.split_once("://").is_some_and(|(_, host)| Some(host) == self.req.header("host"));
        (!is_own).then(|| Finding {
            outcome: Outcome::Detected,
            advice: "If that site is yours, name it and what it may do in the route's CORS middleware.".into(),
            ..refused(
                "cors_violation",
                "security",
                Severity::Low,
                format!("A page of {origin} asked for what the route does not let it."),
            )
        })
    }

    fn grpc_web(&mut self) {
        let kind = self.draft.header("content-type").unwrap_or_default().to_ascii_lowercase();
        let Some(rest) = kind.strip_prefix("application/grpc-web") else { return };
        let is_text = rest.starts_with("-text");
        let format = rest.strip_prefix("-text").unwrap_or(rest).to_owned();
        let wants_text = self.draft.header("accept").unwrap_or_default().to_ascii_lowercase().contains("grpc-web-text");
        self.draft.set("Content-Type", Change::Set(format!("application/grpc{format}")));
        self.draft.want_trailers();
        if is_text {
            self.body.decode_text();
            self.draft.stream();
        }
        self.after.push(After::GrpcWeb(is_text || wants_text));
    }

    async fn transform(&mut self, transform: &'a Transform) -> Result<(), Said> {
        if transform.response.is_some() {
            // What is compressed could not be looked through.
            self.draft.set("Accept-Encoding", Change::Remove);
            self.after.push(After::Replace(transform));
        }
        let kind = self.draft.header("content-type").unwrap_or_default().to_ascii_lowercase();
        let is_this = transform.of_type.as_ref().is_none_or(|of| kind.contains(of.as_str()));
        let is_plain = self.draft.header("content-encoding").is_none();
        let Some((search, with)) = transform.request.as_ref().filter(|_| is_this && is_plain) else { return Ok(()) };
        if self.draft.body == crate::usecase::Body::None {
            return Ok(());
        }
        let held = self.body.hold(CHANGED).await.map_err(|trouble| no_body(&trouble, &self.draft))?;
        // One that is too large to look through is not passed on unseen.
        let Some(held) = held else { return Err(no_body(&Trouble::TooLarge, &self.draft)) };
        replace(held, search.as_bytes(), with.as_bytes());
        let length = held.len();
        self.draft.hold(length);
        Ok(())
    }

    fn compress(&mut self, compress: &'a Compress) {
        let accepted = super::first(self.req, "accept-encoding").unwrap_or_default();
        self.after.push(After::Compress(compress, Reads::of(accepted)));
        // The backend may do it itself, unless it is to be done one way.
        if compress.coding != Coding::Any {
            self.draft.set("Accept-Encoding", Change::Remove);
        }
    }

    /// Has a body looked at on its way that ought to be a text: one that is
    /// as even as noise is none.
    fn measure(&mut self, most: f64) {
        let kind = self.draft.header("content-type").unwrap_or_default().to_ascii_lowercase();
        let is_text = kind.is_empty()
            || ["text/", "json", "xml", "x-www-form-urlencoded", "javascript"].iter().any(|text| kind.contains(text));
        if is_text && self.draft.header("content-encoding").is_none() {
            self.body.measure(most);
        }
    }

    /// Holds all of the body, as long as there is memory for that.
    ///
    /// # Errors
    /// What is answered when the client does not send it.
    pub async fn whole(&mut self, most: u64) -> Result<Held, Said> {
        let total = self.traffic.control.room_for_uploads().total;
        let share = self.share.get_or_insert_with(|| self.traffic.control.share());
        let held = self.body.hold_within(most, (share, total)).await.map_err(|trouble| no_body(&trouble, &self.draft))?;
        if held == Held::Whole {
            let length = self.body.held();
            self.draft.hold(length);
        }
        Ok(held)
    }

    fn limit(&mut self, most: u64) -> Result<(), Said> {
        if self.draft.length().is_some_and(|length| length > most) {
            return Err(no_body(&Trouble::TooLarge, &self.draft));
        }
        self.body.limit(most);
        Ok(())
    }

    /// Holds the body of a request that may be sent more than once, and says
    /// how often it may.
    ///
    /// # Errors
    /// What is answered when the body cannot be had.
    pub async fn repeats(&mut self) -> Result<u32, Said> {
        let may = ["GET", "HEAD", "OPTIONS", "PUT", "DELETE", "TRACE"].contains(&self.draft.method());
        if self.attempts < 2 || !may || self.draft.is_upgrade {
            return Ok(1);
        }
        if self.draft.body == crate::usecase::Body::None {
            return Ok(self.attempts);
        }
        match self.body.hold(REPEATED).await.map_err(|trouble| no_body(&trouble, &self.draft))?.map(|held| held.len()) {
            Some(length) => {
                self.draft.hold(length);
                Ok(self.attempts)
            }
            None => Ok(1),
        }
    }
}

impl Drop for Passage<'_> {
    /// However it ends, this much came of its body.
    fn drop(&mut self) {
        self.tab.taken.set(self.body.seen());
    }
}

fn replace(text: &mut Vec<u8>, search: &[u8], with: &[u8]) {
    let mut filter = super::filter::Filter::Replace { search: search.into(), with: with.into(), rest: Vec::new() };
    let mut last = Vec::new();
    filter.piece(text);
    drop(filter.end(&mut last, &mut None));
    text.append(&mut last);
}
