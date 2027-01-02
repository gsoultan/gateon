// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Which requests get in, decided before their bodies are read and the same
//! for every protocol.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use beerus::{Code, Error, Result};
use data_encoding::BASE64;
use kinetio_http::grpc::{Health, Routes};
use kinetio_http::stream::{BodyReader, ResponseWriter};
use kinetio_http::{Method, Request, Response, Service, StatusCode};

use super::answer;
use super::api::Api;
use super::{caller, dashboard, shield};
use crate::config::Management;
use crate::domain::policy::Ruling;
use crate::domain::rule::Asked;
use crate::domain::{fail, secret};
use crate::usecase::Control;

/// The largest body of somebody with a session.
const MOST: usize = 10 * 1024 * 1024;
/// The largest of anybody else's: a password and a code.
const MOST_OF_A_STRANGER: usize = 64 * 1024;
/// How long a body may bring nothing.
const PATIENCE: Duration = Duration::from_secs(30);

/// Binary configuration comes as a form on these.
const UPLOADS: [&str; 2] = ["/v1/certs/upload", "/v1/geoip/upload"];

/// The operations, behind everything a request has to pass first.
#[derive(Debug)]
pub struct Gate<S> {
    inner: S,
    control: Arc<Control>,
    management: Rc<Management>,
    open: BTreeSet<String>,
}

impl Gate<()> {
    /// Puts `api` behind the gate.
    pub fn new(api: Api, control: Arc<Control>, management: Rc<Management>) -> Result<Gate<impl Service>> {
        let rest = api.rest.build();
        if let Some(e) = rest.error() {
            return Err(Error::internal_msg(format!("two operations claim one path: {e:?}")));
        }
        let health = Health::new();
        health.set_serving("", true);
        let inner =
            Routes::new().add_service(api.rpc).add_service(health).fallback(rest).max_message_size(MOST).read_timeout(PATIENCE);
        Ok(Gate { inner, control, management, open: api.open })
    }
}

fn is_change(method: Method) -> bool {
    !matches!(method, Method::Get | Method::Head | Method::Options | Method::Trace)
}

/// What programs that watch the gateway read.
pub const METRICS: &str = "/metrics";

fn is_api(path: &str) -> bool {
    path == METRICS || path.starts_with("/v1/") || path.starts_with("/gateon.v1.")
}

/// A path that what is behind could read in two ways.
fn is_ambiguous(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    path.contains(['\\', ';', '\0'])
        || ["//", "/./", "/../", "%2f", "%5c", "%2e", "%00"].iter().any(|part| lower.contains(part))
        || path.ends_with("/.")
        || path.ends_with("/..")
}

fn has_body(req: &Request<'_>) -> bool {
    req.header("transfer-encoding").is_some() || req.header("content-length").is_some_and(|l| l.trim() != "0")
}

fn is_acceptable_body(req: &Request<'_>) -> bool {
    let Some(content_type) = req.header("content-type") else { return !has_body(req) };
    let media = content_type.split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
    match media.as_str() {
        "application/json" | "application/proto" => true,
        "multipart/form-data" => UPLOADS.contains(&req.path()),
        _ => media.starts_with("application/connect+") || media.starts_with("application/grpc"),
    }
}

/// Why a request is turned away.
struct Refusal {
    why: Error,
    wait: Option<Duration>,
}

impl From<Error> for Refusal {
    fn from(why: Error) -> Self {
        Self { why, wait: None }
    }
}

impl<S: Service> Gate<S> {
    /// Whether the page that sent this is the gateway's own, or there is
    /// none. Browsers say so in a header no script can set.
    fn is_own_page(&self, req: &Request<'_>) -> bool {
        let origin = req.header("origin").unwrap_or_default().to_ascii_lowercase();
        let is_listed = || self.management.origins.contains(&origin);
        match req.header("sec-fetch-site") {
            Some("same-origin" | "none") => true,
            Some(_) => is_listed(),
            None if origin.is_empty() => true,
            None => {
                let host = req.header("host").unwrap_or_default().to_ascii_lowercase();
                let own = origin.strip_prefix("https://").or_else(|| origin.strip_prefix("http://"));
                own.is_some_and(|o| !o.is_empty() && o == host) || is_listed()
            }
        }
    }

    /// What a page of another site is told, if its site is one that may ask.
    fn across(&self, req: &Request<'_>) -> Option<Ruling> {
        let cors = self.management.cors.as_ref().filter(|_| is_api(req.path()) || self.open.contains(req.path()))?;
        let header = |name: &str| req.header(name);
        cors.judge(&Asked { method: req.method().as_str(), host: "", path: "", header: &header })
    }

    /// Answers a browser that asks before it sends something.
    fn preflight(&self, req: &Request<'_>) -> Response {
        let may = self.across(req).filter(|ruling| ruling.is_preflight && ruling.refusal.is_none());
        let Some(ruling) = may else {
            // No page of another site has business here, so none is told what
            // it might send.
            return Response::text("Method Not Allowed\n").status(StatusCode::METHOD_NOT_ALLOWED);
        };
        match self.check_shape(req) {
            Ok(()) => with(Response::text("").status(StatusCode::NO_CONTENT), ruling),
            Err(refusal) => answer::turn_away(req, &refusal.why, refusal.wait),
        }
    }

    /// The headers of every answer to a request.
    fn usual(&self, req: &Request<'_>, nonce: Option<&str>) -> Vec<(&'static str, Cow<'static, str>)> {
        let ruling = self.across(req).filter(|ruling| !ruling.is_preflight).into_iter().flat_map(|ruling| ruling.headers);
        let across = ruling.map(|(name, value)| (name, Cow::Owned(value)));
        common(req, nonce, caller::is_secure(req, &self.control)).chain(across).collect()
    }

    /// Whether the dashboard answers: everything to be read that is no
    /// operation and no probe.
    fn is_page(&self, req: &Request<'_>) -> bool {
        matches!(req.method(), Method::Get | Method::Head) && !is_api(req.path()) && !self.open.contains(req.path())
    }

    fn check_shape(&self, req: &Request<'_>) -> Result<(), Refusal> {
        let peer = req.peer().map(|p| p.ip());
        if !peer.is_some_and(|ip| self.management.allowed.iter().any(|n| n.contains(ip))) {
            return Err(Error::new(Code::FORBIDDEN, "this address may not use the management API").into());
        }
        if let Some(host) = &self.management.host {
            let given = req.header("host").unwrap_or_default();
            let given = given
                .rsplit_once(':')
                .filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit()))
                .map_or(given, |(name, _)| name);
            if !given.eq_ignore_ascii_case(host) {
                return Err(Error::new(Code::FORBIDDEN, "the management API does not answer to this name").into());
            }
        }
        if is_ambiguous(req.path()) {
            return Err(fail::invalid("ambiguous path").into());
        }
        let is_change = is_change(req.method());
        if (is_change || req.header("upgrade").is_some()) && !self.is_own_page(req) {
            let why = "cross-origin request refused: the management API accepts changes only from its own origin";
            return Err(Error::new(Code::FORBIDDEN, why).into());
        }
        if is_change && is_api(req.path()) && !is_acceptable_body(req) {
            return Err(Error::new(*fail::MEDIA, "unsupported content type: send the request body as application/json").into());
        }
        Ok(())
    }

    /// Lets a request in, with the most its body may hold.
    async fn admit(&self, req: &Request<'_>) -> Result<usize, Refusal> {
        self.check_shape(req)?;
        let path = req.path();
        if !is_api(path) {
            return Ok(MOST_OF_A_STRANGER);
        }
        if !self.open.contains(path) {
            let token = caller::token(req).ok_or_else(fail::session)?;
            self.control.authenticate(token).await?;
            return Ok(MOST);
        }
        // Whoever is signed in has spent theirs; the page asks whether setup
        // is due whenever it loads.
        if is_change(req.method()) {
            self.control.spend(caller::address(req, &self.control)).map_err(|wait| Refusal {
                why: Error::new(*fail::RATE, "too many sign-in requests from this address; try again later"),
                wait: Some(wait),
            })?;
        }
        let length = req.header("content-length").and_then(|l| l.trim().parse::<u64>().ok());
        if length.is_some_and(|l| l > MOST_OF_A_STRANGER as u64) {
            return Err(too_large().into());
        }
        Ok(MOST_OF_A_STRANGER)
    }

    async fn answer(&self, req: &Request<'_>, body: BodyReader, most: usize) -> Response {
        match read(body, most).await {
            Ok(body) => {
                let whole = Request::new(req.method(), req.target(), req.version(), req.headers(), &body).with_peer(req.peer());
                self.inner.call(whole).await
            }
            Err(e) => answer::turn_away(req, &e, None),
        }
    }
}

fn with(response: Response, ruling: Ruling) -> Response {
    ruling.headers.into_iter().fold(response, |response, (name, value)| response.header(name, value))
}

fn too_large() -> Error {
    Error::new(*fail::TOO_LARGE, "the request body is too large")
}

async fn read(mut body: BodyReader, most: usize) -> Result<Vec<u8>> {
    let mut whole = Vec::new();
    loop {
        let more = kinetio::time::timeout(PATIENCE, body.read(&mut whole)).await;
        let more = more.map_err(|_| Error::new(Code::TIMEOUT, "the request body did not arrive in time"))?;
        let more = more.map_err(|_| Error::new(Code::CANCELED, "the request ended before its body"))?;
        if whole.len() > most {
            return Err(too_large());
        }
        if more == 0 {
            return Ok(whole);
        }
    }
}

/// The headers every answer has. What is configured, and who is signed in, is
/// nothing for a cache.
fn common(req: &Request<'_>, nonce: Option<&str>, is_secure: bool) -> impl Iterator<Item = (&'static str, Cow<'static, str>)> {
    let private = is_api(req.path()).then_some(("cache-control", Cow::Borrowed("no-store")));
    shield::headers(nonce, is_secure).chain(private)
}

impl<S: Service> Service for Gate<S> {
    async fn call(&self, req: Request<'_>) -> Response {
        let mut nonce = None;
        let response = if req.method() == Method::Options {
            self.preflight(&req)
        } else {
            match self.admit(&req).await {
                Ok(_) if self.is_page(&req) => match secret::random::<16>() {
                    Ok(random) => dashboard::answer(&req, nonce.insert(BASE64.encode(&random))),
                    Err(e) => answer::turn_away(&req, &e, None),
                },
                Ok(_) => answer::unknown(self.inner.call(req).await),
                Err(refusal) => answer::turn_away(&req, &refusal.why, refusal.wait),
            }
        };
        let usual = self.usual(&req, nonce.as_deref());
        usual.into_iter().fold(response, |response, (name, value)| response.header(name, value))
    }

    /// Everything with a body: who sends it is settled before it is read.
    fn is_stream(&self, req: &Request<'_>) -> bool {
        req.method() != Method::Options && (has_body(req) || is_change(req.method()) || self.inner.is_stream(req))
    }

    async fn call_stream(&self, req: Request<'_>, body: BodyReader, mut response: ResponseWriter) {
        let mut headers = kinetio_http::HeaderList::new();
        for (name, value) in self.usual(&req, None) {
            let _ = headers.insert(name, value);
        }
        response.add_headers(headers);
        let answered = match self.admit(&req).await {
            Ok(_) if self.inner.is_stream(&req) => return self.inner.call_stream(req, body, response).await,
            Ok(most) => answer::unknown(self.answer(&req, body, most).await),
            Err(refusal) => answer::turn_away(&req, &refusal.why, refusal.wait),
        };
        let (status, headers, body) = answered.into_parts();
        response.send_sized_head(status, headers, body.len() as u64);
        if response.write(body.as_bytes()).await.is_ok() {
            response.finish(None);
        }
    }
}
